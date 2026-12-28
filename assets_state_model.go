// Copyright (c) 2026 yaklang.io
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Yaklang-Commercial

package secvec

import (
	"crypto/sha256"
	_ "embed"
	"sync"
)

// embeddedStateClusterModel is the Stage-1 abstaining forest and seven
// Stage-2 threat-family attribution heads trained by cmd/secvec-cluster-train.
//
//go:embed assets/state_cluster.svhf
var embeddedStateClusterModel []byte

var defaultStateClusterModel = sync.OnceValues(func() (*StateClusterModel, error) {
	return DecodeStateClusterModel(embeddedStateClusterModel)
})

// DefaultStateClusterModel lazily decodes and verifies the embedded
// assets/state_cluster.svhf model exactly once.
func DefaultStateClusterModel() (*StateClusterModel, error) {
	return defaultStateClusterModel()
}

var embeddedStateClusterModelHash = sync.OnceValue(func() [32]byte {
	return sha256.Sum256(embeddedStateClusterModel)
})

// EmbeddedStateClusterModelHash returns the SHA-256 digest of the embedded
// state cluster model blob.
func EmbeddedStateClusterModelHash() [32]byte {
	return embeddedStateClusterModelHash()
}

// EmbeddedStateClusterModelSize returns the byte length of the embedded state
// cluster model blob.
func EmbeddedStateClusterModelSize() int {
	return len(embeddedStateClusterModel)
}
