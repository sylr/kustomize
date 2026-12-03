// Copyright 2026 The Kubernetes Authors.
// SPDX-License-Identifier: Apache-2.0

package kv

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"filippo.io/age/armor"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/ssh"
	yage "sylr.dev/yaml/age/v3"

	"sigs.k8s.io/kustomize/api/types"
	"sigs.k8s.io/kustomize/kyaml/filesys"
)

const (
	pqIdentityPath = "/keys/pq.txt"
	otherIdentPath = "/keys/other-pq.txt"
)

// encryptWithAge encrypts plaintext to the given recipients, optionally
// wrapping the result in the age ASCII armor.
func encryptWithAge(t *testing.T, plaintext string, armored bool, recipients ...age.Recipient) []byte {
	t.Helper()

	buf := new(bytes.Buffer)
	var out io.Writer = buf
	var aw io.WriteCloser
	if armored {
		aw = armor.NewWriter(buf)
		out = aw
	}

	w, err := age.Encrypt(out, recipients...)
	require.NoError(t, err)
	_, err = io.WriteString(w, plaintext)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	if aw != nil {
		require.NoError(t, aw.Close())
	}

	return buf.Bytes()
}

// encryptYAMLWithAge encrypts the values tagged with !crypto/age in doc.
func encryptYAMLWithAge(t *testing.T, doc string, recipients ...age.Recipient) []byte {
	t.Helper()

	node := yaml.Node{}
	require.NoError(t, yaml.Unmarshal([]byte(doc), &node))

	out, err := yaml.Marshal(&yage.Wrapper{Value: node.Content[0], Recipients: recipients})
	require.NoError(t, err)

	return out
}

// TestAgePostQuantumDecryption checks that files encrypted to a post-quantum
// (ML-KEM-768 + X25519 hybrid) age recipient are decrypted when the matching
// AGE-SECRET-KEY-PQ-1 identity is given as an age identity source.
func TestAgePostQuantumDecryption(t *testing.T) {
	// Keep the user's SSH keys out of the identities under test.
	t.Setenv("HOME", t.TempDir())
	t.Cleanup(func(old bool) func() {
		return func() { NoAgeDecryption = old }
	}(NoAgeDecryption))
	NoAgeDecryption = false

	pqID, err := age.GenerateHybridIdentity()
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(pqID.String(), "AGE-SECRET-KEY-PQ-1"))
	pqRecipient := pqID.Recipient()
	require.True(t, strings.HasPrefix(pqRecipient.String(), "age1pq1"))

	otherID, err := age.GenerateHybridIdentity()
	require.NoError(t, err)

	fSys := filesys.MakeFsInMemory()
	write := func(path string, content []byte) {
		require.NoError(t, fSys.WriteFile(path, content))
	}
	write(pqIdentityPath, []byte("# post-quantum identity\n"+pqID.String()+"\n"))
	write(otherIdentPath, []byte(otherID.String()+"\n"))
	write("/files/password.txt.age",
		encryptWithAge(t, "s3cr3t", false, pqRecipient))
	write("/files/token.txt.age",
		encryptWithAge(t, "t0k3n", true, pqRecipient))
	write("/files/config.yaml.age",
		encryptYAMLWithAge(t, "user: admin\npassword: !crypto/age s3cr3t\n", pqRecipient))
	write("/files/app.env.age",
		encryptWithAge(t, "USER=admin\nPASSWORD=s3cr3t\n", true, pqRecipient))

	kvl := makeKvLoader(fSys)

	t.Run("file sources", func(t *testing.T) {
		pairs, err := kvl.Load(types.KvPairSources{
			AgeIdentitySources: []string{pqIdentityPath},
			FileSources: []string{
				"files/password.txt.age",
				"files/token.txt.age",
				"files/config.yaml.age",
			},
		})
		require.NoError(t, err)
		require.Equal(t, []types.Pair{
			{Key: "password.txt", Value: "s3cr3t"},
			{Key: "token.txt", Value: "t0k3n"},
			{Key: "config.yaml", Value: "user: admin\npassword: !crypto/age s3cr3t\n"},
		}, pairs)
	})

	t.Run("env source", func(t *testing.T) {
		pairs, err := kvl.Load(types.KvPairSources{
			AgeIdentitySources: []string{pqIdentityPath},
			EnvSources:         []string{"files/app.env.age"},
		})
		require.NoError(t, err)
		require.Equal(t, []types.Pair{
			{Key: "USER", Value: "admin"},
			{Key: "PASSWORD", Value: "s3cr3t"},
		}, pairs)
	})

	t.Run("literal source", func(t *testing.T) {
		armored := encryptWithAge(t, "l1t3r4l", true, pqRecipient)
		pairs, err := kvl.Load(types.KvPairSources{
			AgeIdentitySources: []string{pqIdentityPath},
			LiteralSources:     []string{"literal.txt.age=" + string(armored)},
		})
		require.NoError(t, err)
		require.Equal(t, []types.Pair{{Key: "literal.txt", Value: "l1t3r4l"}}, pairs)
	})

	t.Run("non matching identity", func(t *testing.T) {
		_, err := kvl.Load(types.KvPairSources{
			AgeIdentitySources: []string{otherIdentPath},
			FileSources:        []string{"files/password.txt.age"},
		})
		var noMatch *age.NoIdentityMatchError
		require.ErrorAs(t, err, &noMatch)
	})
}

// setAgeIdentityFiles sets AgeIdentityFiles for the duration of the test.
func setAgeIdentityFiles(t *testing.T, paths ...string) {
	t.Helper()
	old := AgeIdentityFiles
	t.Cleanup(func() { AgeIdentityFiles = old })
	AgeIdentityFiles = paths
}

// TestAgeIdentityFilesReadFromHost checks that operator-supplied identity
// files are read from the host filesystem, outside of the loader's
// filesystem, while kustomization identity sources still go through the
// loader.
func TestAgeIdentityFilesReadFromHost(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Cleanup(func(old bool) func() {
		return func() { NoAgeDecryption = old }
	}(NoAgeDecryption))
	NoAgeDecryption = false

	pqID, err := age.GenerateHybridIdentity()
	require.NoError(t, err)
	rotatedID, err := age.GenerateHybridIdentity()
	require.NoError(t, err)

	keyPath := filepath.Join(t.TempDir(), "id_age_pq")
	require.NoError(t, os.WriteFile(keyPath, []byte(pqID.String()+"\n"), 0o600))

	// The loader's filesystem is in memory: keyPath does not exist in it.
	fSys := filesys.MakeFsInMemory()
	require.NoError(t, fSys.WriteFile("/files/password.txt.age",
		encryptWithAge(t, "s3cr3t", false, pqID.Recipient())))
	require.NoError(t, fSys.WriteFile("/files/rotated.txt.age",
		encryptWithAge(t, "r0t4t3d", false, rotatedID.Recipient())))
	kvl := makeKvLoader(fSys)

	t.Run("operator file outside the loader", func(t *testing.T) {
		setAgeIdentityFiles(t, keyPath)
		pairs, err := kvl.Load(types.KvPairSources{
			FileSources: []string{"files/password.txt.age"},
		})
		require.NoError(t, err)
		require.Equal(t, []types.Pair{{Key: "password.txt", Value: "s3cr3t"}}, pairs)
	})

	t.Run("kustomization source outside the loader", func(t *testing.T) {
		setAgeIdentityFiles(t)
		_, err := kvl.Load(types.KvPairSources{
			AgeIdentitySources: []string{keyPath},
			FileSources:        []string{"files/password.txt.age"},
		})
		require.Error(t, err)
	})

	t.Run("regular file is read again", func(t *testing.T) {
		rotating := filepath.Join(t.TempDir(), "id_age_pq")
		require.NoError(t, os.WriteFile(rotating, []byte(pqID.String()+"\n"), 0o600))
		setAgeIdentityFiles(t, rotating)

		_, err := kvl.Load(types.KvPairSources{
			FileSources: []string{"files/password.txt.age"},
		})
		require.NoError(t, err)

		require.NoError(t, os.WriteFile(rotating, []byte(rotatedID.String()+"\n"), 0o600))
		pairs, err := kvl.Load(types.KvPairSources{
			FileSources: []string{"files/rotated.txt.age"},
		})
		require.NoError(t, err)
		require.Equal(t, []types.Pair{{Key: "rotated.txt", Value: "r0t4t3d"}}, pairs)
	})

	t.Run("SSH file is read again in interactive mode", func(t *testing.T) {
		t.Cleanup(func(old bool) func() {
			return func() { NotInteractive = old }
		}(NotInteractive))
		NotInteractive = false

		sshKey := func() ([]byte, age.Recipient) {
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			require.NoError(t, err)
			block, err := ssh.MarshalPrivateKey(priv, "")
			require.NoError(t, err)
			sshPub, err := ssh.NewPublicKey(pub)
			require.NoError(t, err)
			recipient, err := agessh.NewEd25519Recipient(sshPub)
			require.NoError(t, err)
			return pem.EncodeToMemory(block), recipient
		}
		firstKey, firstRecipient := sshKey()
		secondKey, secondRecipient := sshKey()
		require.NoError(t, fSys.WriteFile("/files/first.txt.age",
			encryptWithAge(t, "f1rst", false, firstRecipient)))
		require.NoError(t, fSys.WriteFile("/files/second.txt.age",
			encryptWithAge(t, "s3c0nd", false, secondRecipient)))

		rotating := filepath.Join(t.TempDir(), "id_ed25519")
		require.NoError(t, os.WriteFile(rotating, firstKey, 0o600))
		setAgeIdentityFiles(t, rotating)
		_, err := kvl.Load(types.KvPairSources{
			FileSources: []string{"files/first.txt.age"},
		})
		require.NoError(t, err)

		require.NoError(t, os.WriteFile(rotating, secondKey, 0o600))
		pairs, err := kvl.Load(types.KvPairSources{
			FileSources: []string{"files/second.txt.age"},
		})
		require.NoError(t, err)
		require.Equal(t, []types.Pair{{Key: "second.txt", Value: "s3c0nd"}}, pairs)
	})

	t.Run("malformed operator file", func(t *testing.T) {
		bad := filepath.Join(t.TempDir(), "bad")
		require.NoError(t, os.WriteFile(bad, []byte("not a key\n"), 0o600))
		setAgeIdentityFiles(t, bad)
		_, err := kvl.Load(types.KvPairSources{
			FileSources: []string{"files/password.txt.age"},
		})
		require.ErrorContains(t, err, "no age identity in")
	})

	t.Run("missing operator file", func(t *testing.T) {
		setAgeIdentityFiles(t, filepath.Join(t.TempDir(), "missing"))
		_, err := kvl.Load(types.KvPairSources{
			FileSources: []string{"files/password.txt.age"},
		})
		require.ErrorIs(t, err, os.ErrNotExist)
	})
}
