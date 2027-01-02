//go:build minirehs_regions

package secvec_tests

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"io"
	"testing"
)

func compressedFixture(t testing.TB, input []byte, wrapped bool) []byte {
	t.Helper()
	var out bytes.Buffer
	var w io.WriteCloser
	if wrapped {
		w = zlib.NewWriter(&out)
	} else {
		var err error
		w, err = flate.NewWriter(&out, flate.DefaultCompression)
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.Write(input); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}
