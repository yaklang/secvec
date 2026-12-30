package secvec_tests

import (
	"crypto/sha256"
	"fmt"
	"testing"
)

// Freeze the full 256d float32 bit patterns from 27435cc with 0fa6a3c.
// The envelope recognizer accepts stream heads and non-alphanumeric
// boundaries. A percent triplet can introduce a distinct boundary.
func TestEncodedEnvelopeEdges(t *testing.T) {
	var r byteVectorReader
	digest := sha256.New()
	for _, tc := range []struct {
		prefix string
		record bool
	}{
		{"Z", false}, {"abc1", false}, {"x=", true}, {"v%20", true}, {"v%2F", true}, {"v%00", true}, {"aé", true}, {"value%20seq", false}, {"x=Z", false}, {"v%20Z", false},
	} {
		for _, lead := range []string{"gAE", "H4sI"} {
			text := tc.prefix + lead + "abcdefghiJK0123456"
			var first string
			for cut := 0; cut <= len(text); cut++ {
				raw := []byte(text)
				if !r.read(raw, cut) {
					t.Fatalf("field for %q, split %d", text, cut)
				}
				clear(raw)
				v, ok := r.result.Vector4x()
				if !ok || (r.result.Records.Records > 0) != tc.record {
					t.Fatalf("field %q, split %d, vector %v, record counts %+v", text, cut, ok, r.result.Records)
				}
				if got := spellingDigest(v); cut == 0 {
					first = got
					digest.Write([]byte(got))
				} else if got != first {
					t.Fatalf("changed vector for %q, split %d", text, cut)
				}
			}
		}
	}
	if got := fmt.Sprintf("%x", digest.Sum(nil)); got != "d8aae68c54248679aa92120e5fca87a5ba016649a437d7ecc5d11be5b62142a6" {
		t.Fatalf("envelope projection changed %s", got)
	}
}
