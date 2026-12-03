// Copyright 2019 The Kubernetes Authors.
// SPDX-License-Identifier: Apache-2.0

package kv

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"filippo.io/age"
	"filippo.io/age/armor"

	"sigs.k8s.io/kustomize/api/ifc"
	"sigs.k8s.io/kustomize/api/internal/generators"
	"sigs.k8s.io/kustomize/api/types"
	"sigs.k8s.io/kustomize/kyaml/errors"
)

var (
	NotInteractive   = true
	NoAgeDecryption  = false
	AgeIdentityFiles = make([]string, 0)
)

var utf8bom = []byte{0xEF, 0xBB, 0xBF}

// loader reads and validates KV pairs.
type loader struct {
	// Used to read the filesystem.
	ldr ifc.Loader

	// Used to validate various k8s data fields.
	validator ifc.Validator
}

func NewLoader(ldr ifc.Loader, v ifc.Validator) ifc.KvLoader {
	return &loader{ldr: ldr, validator: v}
}

func (kvl *loader) Validator() ifc.Validator {
	return kvl.validator
}

func (kvl *loader) Load(
	args types.KvPairSources) (all []types.Pair, err error) {
	ids, err := kvl.getAgeIdentities(args.AgeIdentitySources)
	if err != nil {
		return nil, errors.WrapPrefixf(err,
			"age identity source files: %v",
			args.AgeIdentitySources)
	}

	pairs, err := kvl.keyValuesFromEnvFiles(args.EnvSources, ids)
	if err != nil {
		return nil, errors.WrapPrefixf(err,
			"env source files: %v",
			args.EnvSources)
	}
	all = append(all, pairs...)

	pairs, err = keyValuesFromLiteralSources(args.LiteralSources, ids)
	if err != nil {
		return nil, errors.WrapPrefixf(err,
			"literal sources %v", args.LiteralSources)
	}
	all = append(all, pairs...)

	pairs, err = kvl.keyValuesFromFileSources(args.FileSources, ids)
	if err != nil {
		return nil, errors.WrapPrefixf(err,
			"file sources: %v", args.FileSources)
	}
	return append(all, pairs...), nil
}

func (kvl *loader) getAgeIdentities(sources []string) ([]age.Identity, error) {
	var ids []age.Identity
	if NoAgeDecryption {
		return ids, nil
	}

	var ageErrs []error

	// Operator-supplied identity files (--age-identity) are read from the
	// host filesystem, not through the build's loader, which may be
	// sandboxed to the kustomization root.
	fileIDs, errs, err := loadAgeIdentityFiles(AgeIdentityFiles)
	if err != nil {
		return nil, err
	}
	ids = append(ids, fileIDs...)
	ageErrs = append(ageErrs, errs...)

	// Identity sources declared in a kustomization go through the loader,
	// so a kustomization cannot read files outside of what it is allowed to.
	// They skip the path cache, which holds operator-supplied files; SSH keys
	// are still cached by content, so a passphrase is asked for only once.
	for _, path := range sources {
		path, err := filepath.Abs(os.ExpandEnv(path))
		if err != nil {
			return nil, err
		}
		content, err := kvl.ldr.Load(path)
		if err != nil {
			return nil, err
		}
		srcIDs, err := parseAgeIdentities(path, content)
		if err != nil {
			ageErrs = append(ageErrs, err)
			continue
		}
		ids = append(ids, srcIDs...)
	}

	var paths []string
	var globs = []string{
		path.Join(os.Getenv("HOME"), ".ssh", "id_rsa") + "*",
		path.Join(os.Getenv("HOME"), ".ssh", "id_ed25519") + "*",
	}

	for _, glob := range globs {
		files, err := filepath.Glob(glob)
		if err == nil {
			for _, file := range files {
				if !strings.HasSuffix(file, ".pub") {
					paths = append(paths, file)
				}
			}
		}
	}

	for _, path := range paths {
		content, err := os.ReadFile(path)
		if err != nil {
			continue
		}

		sshids, err := parseSSHIdentity(path, content)
		if err != nil {
			ageErrs = append(ageErrs, err)
			// If the key is explicitly requested, this error will be caught
			// below, otherwise ignore it silently.
			continue
		}
		ids = append(ids, sshids...)
	}

	if len(ids) == 0 && len(ageErrs) > 0 {
		var strs []string
		for _, e := range ageErrs {
			strs = append(strs, e.Error())
		}
		return nil, fmt.Errorf("AGE errors: %s", strings.Join(strs, "; "))
	}

	return ids, nil
}

func keyValuesFromLiteralSources(sources []string, ids []age.Identity) ([]types.Pair, error) {
	var kvs []types.Pair

	for _, s := range sources {
		k, v, err := parseLiteralSource(s)
		if err != nil {
			return nil, err
		}
		if strings.HasSuffix(k, ".age") {
			k = strings.TrimSuffix(k, ".age")
			content := []byte(v)
			if strings.HasSuffix(k, ".yaml") || strings.HasSuffix(k, ".yml") {
				content, err = decryptInPlaceYAMLWithAge(content, ids)
			} else {
				content, err = decryptValueWithAge(content, ids)
			}
			if err != nil {
				return nil, err
			}
			v = string(content)
		}
		kvs = append(kvs, types.Pair{Key: k, Value: v})
	}
	return kvs, nil
}

func (kvl *loader) keyValuesFromFileSources(sources []string, ids []age.Identity) ([]types.Pair, error) {
	var kvs []types.Pair

	for _, s := range sources {
		k, fPath, err := generators.ParseFileSource(s)
		if err != nil {
			return nil, err
		}
		content, err := kvl.ldr.Load(fPath)
		if err != nil {
			return nil, err
		}
		if strings.HasSuffix(fPath, ".age") {
			k = strings.TrimSuffix(k, ".age")

			if (strings.HasSuffix(k, ".yaml") || strings.HasSuffix(k, ".yml")) &&
				!bytes.HasPrefix(content, []byte(armor.Header)) {
				// If key has .yaml or .yml extension and has no age armor header
				// then we try inline decrypting of the file.
				content, err = decryptInPlaceYAMLWithAge(content, ids)
			} else {
				content, err = decryptValueWithAge(content, ids)
			}
			if err != nil {
				return nil, err
			}
		}
		kvs = append(kvs, types.Pair{Key: k, Value: string(content)})
	}
	return kvs, nil
}

func (kvl *loader) keyValuesFromEnvFiles(paths []string, ids []age.Identity) ([]types.Pair, error) {
	var kvs []types.Pair
	for _, p := range paths {
		content, err := kvl.ldr.Load(p)
		if err != nil {
			return nil, err
		}
		if strings.HasSuffix(p, ".age") {
			content, err = decryptValueWithAge(content, ids)
			if err != nil {
				return nil, err
			}
		}
		more, err := kvl.keyValuesFromLines(content)
		if err != nil {
			return nil, err
		}
		kvs = append(kvs, more...)
	}
	return kvs, nil
}

// keyValuesFromLines parses given content in to a list of key-value pairs.
func (kvl *loader) keyValuesFromLines(content []byte) ([]types.Pair, error) {
	var kvs []types.Pair

	scanner := bufio.NewScanner(bytes.NewReader(content))
	currentLine := 0
	for scanner.Scan() {
		// Process the current line, retrieving a key/value pair if
		// possible.
		scannedBytes := scanner.Bytes()
		kv, err := kvl.keyValuesFromLine(scannedBytes, currentLine)
		if err != nil {
			return nil, err
		}
		currentLine++

		if len(kv.Key) == 0 {
			// no key means line was empty or a comment
			continue
		}

		kvs = append(kvs, kv)
	}
	return kvs, nil
}

// KeyValuesFromLine returns a kv with blank key if the line is empty or a comment.
func (kvl *loader) keyValuesFromLine(line []byte, currentLine int) (types.Pair, error) {
	kv := types.Pair{}

	if !utf8.Valid(line) {
		return kv, fmt.Errorf("line %d has invalid utf8 bytes : %v", line, string(line))
	}

	// We trim UTF8 BOM from the first line of the file but no others
	if currentLine == 0 {
		line = bytes.TrimPrefix(line, utf8bom)
	}

	// trim the line from all leading whitespace first
	line = bytes.TrimLeftFunc(line, unicode.IsSpace)

	// If the line is empty or a comment, we return a blank key/value pair.
	if len(line) == 0 || line[0] == '#' {
		return kv, nil
	}

	data := strings.SplitN(string(line), "=", 2)
	key := data[0]
	if err := kvl.validator.IsEnvVarName(key); err != nil {
		return kv, err
	}

	if len(data) == 2 {
		kv.Value = data[1]
	} else {
		// If there is no value (no `=` in the line), we set the value to an empty string
		kv.Value = ""
	}
	kv.Key = key
	return kv, nil
}

// ParseLiteralSource parses the source key=val pair into its component pieces.
// This functionality is distinguished from strings.SplitN(source, "=", 2) since
// it returns an error in the case of empty keys, values, or a missing equals sign.
func parseLiteralSource(source string) (keyName, value string, err error) {
	// leading equal is invalid
	if strings.Index(source, "=") == 0 {
		return "", "", fmt.Errorf("invalid literal source %v, expected key=value", source)
	}
	// split after the first equal (so values can have the = character)
	items := strings.SplitN(source, "=", 2)
	if len(items) != 2 {
		return "", "", fmt.Errorf("invalid literal source %v, expected key=value", source)
	}
	return items[0], removeQuotes(items[1]), nil
}

// removeQuotes removes the surrounding quotes from the provided string only if it is surrounded on both sides
// rather than blindly trimming all quotation marks on either side.
func removeQuotes(str string) string {
	if len(str) < 2 || str[0] != str[len(str)-1] {
		return str
	}
	if str[0] == '"' || str[0] == '\'' {
		return str[1 : len(str)-1]
	}
	return str
}
