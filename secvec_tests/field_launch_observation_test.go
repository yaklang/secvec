package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// Observe the committed role on the original spelling. The independent
// native and portable readers and a split FieldSession must agree even
// when a spelling has additional decoded interpretations.
func committedLaunch(t *testing.T, readers []*actionInput) func([]byte) bool {
	t.Helper()
	return func(raw []byte) bool {
		t.Helper()
		var role int32
		for i, reader := range readers {
			var got int32
			reader.read(t, raw, func(a ragel.FlowActions) { got = namedRegister(t, a, ragel.TrackRaw, "scalar_launch") })
			if i != 0 && got != role {
				t.Fatalf("launch role mismatch reader=%d width=%d got=%d want=%d", i, len(raw), got, role)
			}
			role = got
		}
		return role != 0
	}
}
