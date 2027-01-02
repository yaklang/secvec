//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"net/url"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

func TestFieldLeadsAreLocalToTrack(t *testing.T) {
	for _, reader := range actionInputs(t) {
		for _, text := range []string{"BAh0", "baH0", "PK", "PCa", "aC:Ed", "AC-ed", "aaCed", "aCed", "eyJX", "EYJX", "%65yJX", "text", "_wEX", "%50DX"} {
			raw := []byte(text)
			reader.read(t, raw, func(a ragel.FlowActions) {
				for _, tr := range []ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
					v := raw
					if tr == ragel.TrackDecoded {
						if !a.Statistics().HasDecoded {
							continue
						}
						// Only percent-escaped ASCII appears in these fixtures.
						decoded, err := url.PathUnescape(text)
						if err != nil {
							t.Fatal(err)
						}
						// TrackDecoded carries the ASCII-folded spelling. Derive the
						// reference independently of the action reader.
						v = []byte(decoded)
						upper := false
						for i, c := range v {
							v[i] = referenceLowerByte(c)
							upper = upper || v[i] != c
						}
						if upper != a.Statistics().URLDecodedUpper {
							t.Fatal("lost pre-fold uppercase evidence")
						}
						if len(v) != a.Statistics().NormLen {
							t.Fatal("decoded width", len(v))
						}
					}
					b, known := a.Literals(tr).Anchors(fieldplan.Leads())
					if !known || (len(v) >= 4 && b&fieldplan.LeadSerial != 0) != referenceSerializationPrefix(v) ||
						(len(v) >= 3 && b&fieldplan.LeadTransfer != 0) != referenceTransferPrefix(v) ||
						(b&fieldplan.LeadEnvelope != 0) != (len(v) >= 3 && string(v[:3]) == "eyJ") ||
						(b&fieldplan.LeadObjectStream != 0) != referenceObjectPrefix(v) {
						t.Errorf("%q track %v flags %x, known %t", text, tr, b, known)
					}
				}
			})
		}
	}
}
