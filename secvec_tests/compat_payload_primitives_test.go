package secvec_tests

import (
	"encoding/base64"
	"slices"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/projector"
)

func TestActiveChainMaskTracks(t *testing.T) {
	for _, reader := range actionInputs(t) {
		const stmt = "UNION SELECT name FROM catalog"
		const name = "sql_union_core"
		cid := slices.Index(secvec.InspectPayloadCompilation().ChainNames, name)
		if cid < 0 || cid >= 64 {
			t.Fatalf("unexpected chain index %d", cid)
		}
		mask := uint64(1) << cid
		for _, tt := range []struct {
			input string
			track ragel.TrackKind
		}{
			{stmt, ragel.TrackRaw},
			{"%55NION%20SELECT%20name%20FROM%20catalog", ragel.TrackDecoded},
			{base64.StdEncoding.EncodeToString([]byte(stmt)), ragel.TrackBase64},
		} {
			b := []byte(tt.input)
			reader.read(t, b, func(observation ragel.FlowActions) {
				if c, ok := observation.Chain(tt.track, name); !ok || c.Unfenced == 0 {
					t.Fatalf("missing witness on track %d", tt.track)
				}
				for _, dec := range []bool{false, true} {
					for _, b64 := range []bool{false, true} {
						a := observation.Results()
						active := projector.ActiveChainMask(&a, dec, b64)&mask != 0
						want := tt.track == ragel.TrackRaw || dec && tt.track == ragel.TrackDecoded || b64 && tt.track == ragel.TrackBase64
						if active != want {
							t.Errorf("track=%d dec=%v b64=%v active=%v want=%v", tt.track, dec, b64, active, want)
						}
					}
				}
			})
		}
	}
}
