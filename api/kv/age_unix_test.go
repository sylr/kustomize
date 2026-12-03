// Copyright 2026 The Kubernetes Authors.
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package kv

import (
	"fmt"
	"os"
	"testing"

	"filippo.io/age"
	"github.com/stretchr/testify/require"

	"sigs.k8s.io/kustomize/api/types"
	"sigs.k8s.io/kustomize/kyaml/filesys"
)

// TestAgeIdentityFileFromPipe checks that an identity given through a pipe,
// as with --age-identity=<(cmd), is still available to the generators that
// run after the first one drained the pipe.
func TestAgeIdentityFileFromPipe(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Cleanup(func(old bool) func() {
		return func() { NoAgeDecryption = old }
	}(NoAgeDecryption))
	NoAgeDecryption = false

	pqID, err := age.GenerateHybridIdentity()
	require.NoError(t, err)

	r, w, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() { r.Close() })
	_, err = w.WriteString(pqID.String() + "\n")
	require.NoError(t, err)
	require.NoError(t, w.Close())

	// A pipe is read once per process: forget it when the test ends, as
	// the next test may get a new pipe at the same /dev/fd/N.
	path := fmt.Sprintf("/dev/fd/%d", r.Fd())
	t.Cleanup(func() { removeAgeIdentitiesFromCacheByPath(path) })
	setAgeIdentityFiles(t, path)

	fSys := filesys.MakeFsInMemory()
	require.NoError(t, fSys.WriteFile("/files/password.txt.age",
		encryptWithAge(t, "s3cr3t", false, pqID.Recipient())))
	kvl := makeKvLoader(fSys)

	// One Load per secretGenerator.
	for i := range 3 {
		pairs, err := kvl.Load(types.KvPairSources{
			FileSources: []string{"files/password.txt.age"},
		})
		require.NoError(t, err, "generator %d", i)
		require.Equal(t, []types.Pair{{Key: "password.txt", Value: "s3cr3t"}}, pairs)
	}
}
