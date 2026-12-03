package kv

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"filippo.io/age/armor"
	"golang.org/x/crypto/ssh"

	"go.yaml.in/yaml/v3"
	"golang.org/x/term"
	yage "sylr.dev/yaml/age/v3"
)

type ageIdentityFiles map[string][]age.Identity
type ageIdentityCache map[[sha256.Size]byte]age.Identity

var (
	// ageIdentitiesByPath maps the absolute path of an operator-supplied
	// file that cannot be read twice, such as a pipe, to its identities.
	ageIdentitiesByPath        ageIdentityFiles = make(ageIdentityFiles)
	sshAgeIdentitiesCache      ageIdentityCache = make(ageIdentityCache)
	sshAgeIdentitiesCacheMutex sync.RWMutex     = sync.RWMutex{}

	// ageIdentityFilesMutex serializes the reading of operator-supplied
	// identity files, so that concurrent builds do not race to drain a pipe.
	ageIdentityFilesMutex sync.Mutex
)

// loadAgeIdentityFiles reads and parses the operator-supplied identity
// files from the host filesystem. A file that cannot be read is a fatal
// error. A file that does not hold an age or SSH identity is returned in
// errs, so the caller can report it if no identity is loaded at all.
//
// A file that is not a regular file, such as a pipe given with
// --age-identity=<(cmd), is read once per process and its identities are
// cached by path: the first read drains the pipe, so the next build would
// read nothing. With <(cmd) the process inherits /dev/fd/N and keeps it open,
// so the path names the same pipe for the life of the process. A caller that
// closes such a file and gives a new one at the same path gets the cached
// identities: there is no reliable way to tell two pipes apart (macOS reuses
// pipe inode numbers, a named pipe keeps its inode), and probing a named pipe
// can discard what its next writer sends. Regular files are read again on
// each call, so a rotated key is picked up.
func loadAgeIdentityFiles(paths []string) (ids []age.Identity, errs []error, err error) {
	ageIdentityFilesMutex.Lock()
	defer ageIdentityFilesMutex.Unlock()

	for _, p := range paths {
		p, err := filepath.Abs(os.ExpandEnv(p))
		if err != nil {
			return nil, nil, err
		}
		if cached := getAgeIdentitiesFromCacheByPath(p); cached != nil {
			ids = append(ids, cached...)
			continue
		}
		content, fi, err := readAgeIdentityFile(p)
		if err != nil {
			return nil, nil, err
		}
		fileIDs, err := parseAgeIdentities(p, content)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !fi.Mode().IsRegular() {
			addAgeIdentitiesToCacheByPath(p, fileIDs)
		}
		ids = append(ids, fileIDs...)
	}

	return ids, errs, nil
}

// readAgeIdentityFile reads the file at path and returns its content and
// the description of the file it was read from.
func readAgeIdentityFile(path string) ([]byte, os.FileInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	content, err := io.ReadAll(f)
	if err != nil {
		return nil, nil, err
	}

	return content, fi, nil
}

// parseAgeIdentities parses content as native age identities (X25519 or
// post-quantum), and falls back to an SSH private key.
func parseAgeIdentities(name string, content []byte) ([]age.Identity, error) {
	ids, ageErr := age.ParseIdentities(bytes.NewReader(content))
	if ageErr == nil {
		return ids, nil
	}
	ids, sshErr := parseSSHIdentity(name, content)
	if sshErr != nil {
		return nil, fmt.Errorf("no age identity in %q: %v; %v", name, ageErr, sshErr)
	}

	return ids, nil
}

func decryptValueWithAge(value []byte, ids []age.Identity) ([]byte, error) {
	if len(ids) == 0 {
		if NoAgeDecryption {
			return value, nil
		}
	}

	var r io.Reader
	if bytes.HasPrefix(value, []byte(armor.Header)) {
		rr := bytes.NewBuffer(value)
		r = armor.NewReader(rr)
	} else {
		r = bytes.NewBuffer(value)
	}

	rd, err := age.Decrypt(r, ids...)
	if err != nil {
		if errors.Is(err, &age.NoIdentityMatchError{}) {
			if NoAgeDecryption {
				// No identities matched, but decryption is disabled, so just return the original content.
				return value, nil
			} else {
				return value, err
			}
		}
		return value, err
	}
	buf := new(bytes.Buffer)
	_, err = buf.ReadFrom(rd)
	if err != nil {
		return value, err
	}
	value = buf.Bytes()

	return value, nil
}

func decryptInPlaceYAMLWithAge(value []byte, ids []age.Identity) ([]byte, error) {
	if NoAgeDecryption {
		return value, nil
	}

	in := bytes.NewBuffer(value)

	node := yaml.Node{}
	w := yage.Wrapper{
		Value:      &node,
		Identities: ids,
	}

	out := new(bytes.Buffer)
	decoder := yaml.NewDecoder(in)
	encoder := yaml.NewEncoder(out)
	encoder.SetIndent(2)
	encoder.CompactSeqIndent()

	for {
		err := decoder.Decode(&w)

		if err == io.EOF {
			break
		} else if errors.Is(err, &age.NoIdentityMatchError{}) {
			if NoAgeDecryption {
				// No identities matched, but decryption is disabled, so just return the original content.
				return value, nil
			} else {
				return value, err
			}
		} else if err != nil {
			return value, err
		}

		err = encoder.Encode(&node)

		if err != nil {
			return value, err
		}
	}

	return out.Bytes(), nil
}

// Following code has been copied from:
// - https://github.com/FiloSottile/age/blob/31e0d226807f679cce89b67dfde6201b62582158/cmd/age/parse.go
// - https://github.com/FiloSottile/age/blob/31e0d226807f679cce89b67dfde6201b62582158/cmd/age/encrypted_keys.go

func parseSSHIdentity(name string, pemBytes []byte) ([]age.Identity, error) {
	if id := getSSHAgeIdentityFromCache(pemBytes); id != nil {
		return []age.Identity{id}, nil
	}

	id, err := agessh.ParseIdentity(pemBytes)
	if sshErr, ok := err.(*ssh.PassphraseMissingError); ok {
		if NotInteractive {
			return nil, fmt.Errorf("key %q password protected but we are in non interactive mode", name)
		}
		pubKey := sshErr.PublicKey
		if pubKey == nil {
			pubKey, err = readPubFile(name)
			if err != nil {
				return nil, err
			}
		}
		passphrasePrompt := func() ([]byte, error) {
			fmt.Fprintf(os.Stderr, "Enter passphrase for %q: ", name)
			pass, err := readPassphrase()
			if err != nil {
				return nil, fmt.Errorf("could not read passphrase for %q: %v", name, err)
			}
			return pass, nil
		}
		id, err = agessh.NewEncryptedSSHIdentity(pubKey, pemBytes, passphrasePrompt)
		if err != nil {
			return nil, err
		}
	}
	if err != nil {
		return nil, fmt.Errorf("malformed SSH identity in %q: %v", name, err)
	}

	// Only cache keys in interactive mode because we probably don't want to keep
	// in memory unlocked ssh private keys.
	if !NotInteractive {
		addSSHAgeIdentityToCache(pemBytes, id)
	}

	return []age.Identity{id}, nil
}

func readPubFile(name string) (ssh.PublicKey, error) {
	if name == "-" {
		return nil, fmt.Errorf(`failed to obtain public key for "-" SSH key
Use a file for which the corresponding ".pub" file exists, or convert the private key to a modern format with "ssh-keygen -p -m RFC4716"`)
	}
	f, err := os.Open(name + ".pub")
	if err != nil {
		return nil, fmt.Errorf(`failed to obtain public key for %q SSH key: %v
Ensure %q exists, or convert the private key %q to a modern format with "ssh-keygen -p -m RFC4716"`, name, err, name+".pub", name)
	}
	defer f.Close()
	contents, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("failed to read %q: %v", name+".pub", err)
	}
	pubKey, _, _, _, err := ssh.ParseAuthorizedKey(contents)
	if err != nil {
		return nil, fmt.Errorf("failed to parse %q: %v", name+".pub", err)
	}
	return pubKey, nil
}

func readPassphrase() ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		tty, err := os.Open("/dev/tty")
		if err != nil {
			return nil, fmt.Errorf("standard input is not available or not a terminal, and opening /dev/tty failed: %v", err)
		}
		defer tty.Close()
		fd = int(tty.Fd())
	}
	defer fmt.Fprintf(os.Stderr, "\n")
	p, err := term.ReadPassword(fd)
	if err != nil {
		return nil, err
	}
	return p, nil
}

func getAgeIdentitiesFromCacheByPath(path string) []age.Identity {
	sshAgeIdentitiesCacheMutex.RLock()
	defer sshAgeIdentitiesCacheMutex.RUnlock()

	return ageIdentitiesByPath[path]
}

func addAgeIdentitiesToCacheByPath(path string, ids []age.Identity) {
	sshAgeIdentitiesCacheMutex.Lock()
	defer sshAgeIdentitiesCacheMutex.Unlock()

	ageIdentitiesByPath[path] = ids
}

func removeAgeIdentitiesFromCacheByPath(path string) {
	sshAgeIdentitiesCacheMutex.Lock()
	defer sshAgeIdentitiesCacheMutex.Unlock()

	delete(ageIdentitiesByPath, path)
}

func getSSHAgeIdentityFromCache(pemBytes []byte) age.Identity {
	sha256 := sha256.Sum256(pemBytes)

	sshAgeIdentitiesCacheMutex.RLock()
	defer sshAgeIdentitiesCacheMutex.RUnlock()

	if id, ok := sshAgeIdentitiesCache[sha256]; ok {
		return id
	}

	return nil
}

func addSSHAgeIdentityToCache(pemBytes []byte, id age.Identity) {
	sha256 := sha256.Sum256(pemBytes)

	sshAgeIdentitiesCacheMutex.Lock()
	defer sshAgeIdentitiesCacheMutex.Unlock()

	sshAgeIdentitiesCache[sha256] = id
}
