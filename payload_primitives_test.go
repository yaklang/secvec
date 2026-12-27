package secvec

import (
	"encoding/base64"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// Exercise the full projection even on the fast path. A zero chain
// count alone says nothing about stand-alone indicators or the
// document flags used by downstream suppression.
func FuzzEmptyPrimitiveProjection(f *testing.F) {
	for _, s := range []string{"ordinary text", "middle%20section", "alpha,beta,gamma", "a%2Fb%3Fx%3D1", "https://docs.example.test/", "..", "[Service]\nKey=value", "no rules", "abc%20%20%20%20%20", "日本語", "a%2Fb", "one\x00\x00\x01", "%26%26", "a.b.", "abcd[0]=1", "x%3Cem%3Es%3C%2Fem%3E", "/*abc*/", "a\nb\n"} {
		f.Add([]byte(s))
	}
	e := getRulesEngine()
	ws := e.acquireWorkspace()
	f.Cleanup(func() { e.releaseWorkspace(ws) })
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) == 0 || len(b) > 4096 {
			return
		}
		opts := summaryStreamOptions(e, len(b))
		if _, err := e.prog.ScanStream(b, 0, opts, ws.sc); err != nil {
			t.Fatal(err)
		}
		var sum segmentSummary
		p := SegmentSpan{End: len(b)}
		summarizePreScannedSegment(e, ws, b, p, 0, &sum)
		if !sum.zeroChainHits {
			return
		}
		sc := ws.sc
		st := &sc.Stats
		decoded := st.HasDecoded && len(sc.NormBytes()) > 0
		arithmetic := sc.TrackSlot(ragel.TrackRaw, e.slots.arithProbeScore)
		tr := ragel.TrackRaw
		var norm []byte
		if decoded {
			tr = ragel.TrackDecoded
			norm = sc.NormBytes()
			arithmetic = max(arithmetic, sc.TrackSlot(tr, e.slots.arithProbeScore))
		} else if st.Uppers == 0 {
			norm = b
		}
		magic := sc.HasFlag(e.flags.javaSerMagic)
		arith := float32(arithmetic) / 100
		var chains [64]float32
		var bigrams [ragel.MaxCategories][ragel.MaxCategories]uint16
		for _, profile := range [...]SensitivityProfile{SensitivityBalanced, SensitivityCodeAndDocSafe, SensitivityStrict} {
			v := fullProjection.evaluatePreScannedSegmentVector(e, ws, b, b, p, profile, st.LexUnclosedQuote, st.LexBracketImb, false, false, &sum)
			if e.independentPrimitive(ws, &v, arith, magic, decoded) {
				continue
			}
			expected := v
			act := e.projectPrimitives(&expected, ws, &sum, profile, &chains, &bigrams, b, norm, e.textForm(ws.sc, tr), tr, arith, magic, false, false)
			if act != (primitiveFacts{}) || v != expected {
				t.Fatalf("missing signal on track %d, profile %d, bytes %d", tr, profile, len(b))
			}
		}
	})
}

func TestActiveChainMaskTracks(t *testing.T) {
	e := getRulesEngine()
	ws := e.acquireWorkspace()
	defer e.releaseWorkspace(ws)
	const stmt = "UNION SELECT name FROM catalog"
	cid := e.ids.sqlUnionCore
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
		if _, err := e.prog.ScanStream(b, 0, summaryStreamOptions(e, len(b)), ws.sc); err != nil {
			t.Fatal(err)
		}
		if ws.sc.TrackUnfencedHits(tt.track, cid) == 0 {
			t.Fatalf("missing witness on track %d", tt.track)
		}
		for _, dec := range []bool{false, true} {
			for _, b64 := range []bool{false, true} {
				active := activeChainMask(ws.sc, dec, b64)&mask != 0
				want := tt.track == ragel.TrackRaw || dec && tt.track == ragel.TrackDecoded || b64 && tt.track == ragel.TrackBase64
				if active != want {
					t.Errorf("track=%d dec=%v b64=%v active=%v want=%v", tt.track, dec, b64, active, want)
				}
			}
		}
	}
}
