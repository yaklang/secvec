//go:build minirehs_regions

package main

import (
	"bytes"

	"io"
	"os"
	"path/filepath"

	"testing"
)

func TestHTTPSemanticReplayOptions(t *testing.T) {
	args := []string{"-http-semantic-rank", "request.svhs", "-semantic-rank", "teacher.svsr"}
	for _, suffix := range [][]string{
		nil, {"-result", "-mode", "payload"}, {"-result", "-structure", "all"},
		{"-result", "-field-rank", "field"}, {"-result", "-joint-rank", "joint"},
		{"-result", "-structure-tokens", "64"}, {"-result", "-all-fields"},
	} {
		if _, err := parse(append(args, suffix...), io.Discard); err == nil {
			t.Fatal("accepted incompatible options", suffix)
		}
	}
	if _, err := parse([]string{"-result", "-http-semantic-rank", "request.svhs"}, io.Discard); err == nil {
		t.Fatal("accepted unbound request forest")
	}
	o, err := parse(append(args, "-result"), io.Discard)
	if err != nil || o.capture != "unknown" {
		t.Fatal(err, o.capture)
	}
	o.semanticRank = filepath.Join(t.TempDir(), "bad")
	if err = os.WriteFile(o.semanticRank, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = run(o, bytes.NewReader(nil), io.Discard); err == nil {
		t.Fatal("invalid teacher")
	}
}
