package secvec_tests

import (
	"crypto/sha256"
	"fmt"
	"runtime"
	"testing"

	"github.com/yaklang/secvec/secvec_tests/testdata/verification"
)

// Read the same unit fixtures as the embedding suite. Their independent
// digest below protects the original fixture bytes and names.
func verificationInputs(t *testing.T) map[string]string {
	t.Helper()
	selected := make(map[string]bool, len(namedPayloads))
	for _, ref := range namedPayloads {
		selected[ref.name] = true
	}
	inputs := make(map[string]string, len(selected))
	for _, tc := range verification.Corpus() {
		if !selected[tc.Name] {
			continue
		}
		if _, exists := inputs[tc.Name]; exists {
			t.Fatalf("duplicate original fixture %q", tc.Name)
		}
		inputs[tc.Name] = string(tc.Data)
	}
	return inputs
}

// The inputs are locked separately from the vectors. A deleted, edited or
// renamed fixture is a test failure, even when it has the same projection.
func payloads(t *testing.T) []payloadCase {
	t.Helper()
	inputs := verificationInputs(t)
	cases := append([]payloadCase(nil), literalPayloads...)
	h := sha256.New()
	for _, ref := range namedPayloads {
		text, ok := inputs[ref.name]
		if !ok {
			t.Fatalf("missing original fixture %q", ref.name)
		}
		fmt.Fprintf(h, "%s:%x\n", ref.name, sha256.Sum256([]byte(text)))
		cases = append(cases, payloadCase{ref.name, text, ref.want})
	}
	if fmt.Sprintf("%x", h.Sum(nil)) != verificationDigest {
		t.Fatal("original unit fixture bytes changed")
	}
	return cases
}

// As in TestEmbedRagelC99VsPureGoBitExactParity, the old folded sketch
// rounds differently with arm64 FMA. These pairs were measured separately
// on arm64 and amd64. Neither backend accepts a numeric tolerance.
func sketchValue(arm64, amd64 float32) float32 {
	switch runtime.GOARCH {
	case "amd64", "386", "arm":
		return amd64
	}
	return arm64
}
