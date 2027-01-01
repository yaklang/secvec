//go:build secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"github.com/yaklang/secvec"
	"testing"
)

func TestContentObservationViews(t *testing.T) {
	for _, size := range []int{3, 511, 512, 513, 8191, 8192, 8193, 65536, 65537} {
		raw := bytes.Repeat([]byte("a%20z "), size/6+1)[:size]
		for _, mode := range []secvec.ContentMode{secvec.ContentCompact, secvec.ContentDetailed} {
			var x, y secvec.ContentObservation
			v, err := x.ReadDerived(raw, mode, false)
			if err != nil {
				t.Fatal(err)
			}
			if err := y.Read(raw, mode, true); err != nil {
				t.Fatal(err)
			}
			a, b := x.Views(), y.Views()
			if a != b || a.Raw.Bytes != size || a.Raw.Mode != mode || a.Incomplete != (size > secvec.ContentDecodeLimit) || a.Raw.Vector != x.Vector() {
				t.Fatalf("mode %d size %d", mode, size)
			}
			if !a.Incomplete && a.NormalizedBytes != len(v.Normalized) {
				t.Fatalf("decoded coverage %d", size)
			}
			if mode == secvec.ContentDetailed {
				want, err := secvec.EmbedContentViews(raw)
				if err != nil || a != want {
					t.Fatalf("embedded views %d %v", size, err)
				}
			}
		}
	}
}
