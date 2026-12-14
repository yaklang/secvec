//go:build minirehs_regions && secvec_training

package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestSemanticExportContract(t *testing.T) {
	if binary.Size(semanticRequest{}) != 68 || binary.Size(semanticValue{}) != 56+4*393 {
		t.Fatal("SVHS0001 layout")
	}
	path := filepath.Join(t.TempDir(), "teacher")
	if err := os.WriteFile(path, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, cfg := range []struct {
		mode string
		set  setOptions
	}{
		{"http-semantic", setOptions{}},
		{"http", setOptions{teacher: path}},
		{"grams", setOptions{teacher: path}},
		{"http-semantic", setOptions{teacher: path, size: 1}},
		{"http-semantic", setOptions{teacher: path}},
	} {
		if err := exportSet(cfg.mode, "all", 0, false, cfg.set, bytes.NewReader(nil), io.Discard); err == nil {
			t.Fatal(cfg)
		}
	}
}
