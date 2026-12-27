//go:build minirehs_regions

package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestRequestCaptureDeferred(t *testing.T) {
	// Inert decisions let the adapter test priority and track ownership
	// independently of the field classifiers.
	primary := recordMatch{scalarProof{"note", "first"}, 3, 7, false}
	deferred := scalarProof{"calendar", "second"}
	var empty recordMatch
	for _, tr := range []ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if got := primary.withDeferredProtocol(deferred, true, 19, tr); got != primary {
			t.Fatal("prior decision lost", got)
		}
		if got := empty.withDeferredProtocol(deferred, false, 19, tr); got != empty {
			t.Fatal("complete envelope", got)
		}
		if got := empty.withDeferredProtocol(scalarProof{}, true, 19, tr); got != empty {
			t.Fatal("empty fallback", got)
		}
		if got := empty.withDeferredProtocol(deferred, true, 19, tr); got != (recordMatch{deferred, 0, 19, tr == ragel.TrackDecoded}) {
			t.Fatal("wrong ownership", got)
		}
	}
}
