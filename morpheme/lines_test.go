package morpheme

import (
	"net/url"
	"strings"
	"testing"
)

func TestCompleteLineRecord(t *testing.T) {
	w := NewWorkspace()
	cfg := DefaultConfig()
	cfg.Mode = ModeForm
	cfg.DeclaredOnly = true
	for _, s := range []string{"first second\r\n\r\nlast", "first second\r\n\r\nlast\r\n"} {
		for _, raw := range []string{s, url.QueryEscape(s), strings.Replace(s, "last", "%6Cast", 1)} {
			b := []byte(raw)
			for i := 0; i <= len(b); i++ {
				w.Reset(cfg)
				w.FeedChunk(b[:i])
				w.FeedChunk(b[i:])
				w.InsertTransportBoundary()
				w.Finish()
				v, ok := w.CompleteLineRecord()
				if !ok || v.Len() != 3 || len(v.Line(0)) != 2 || len(v.Line(1)) != 0 || len(v.Line(2)) != 1 || v.Terminated() != strings.HasSuffix(s, "\n") || len(v.Line(3)) != 0 || len(v.Line(-1)) != 0 || !w.IdentifierIs(v.Line(2)[0], "last") {
					t.Fatalf("layout %q at chunk %d: ok=%t rows=%d status=%d", raw, i, ok, v.Len(), w.Status)
				}
			}
		}
	}
	for _, s := range []string{"a b", "a \r\nb", "a\tword\r\nb", "a\r\n b", "a\n\rb", "a\rb\nc", "a\n\rb\r\n", "a\r\nb\r", "a\r\nb\n", "a\r\n\x00b", "a\r\nb\v", "x /*note*/ y\r\nz", "x\r\n\"y\r\nz\"", strings.Repeat("q\r\n", 9) + "z", strings.Repeat("q ", MaxRetainedAtoms) + "z\r\nx", "a\r\n\u200bb"} {
		w.Scan([]byte(s), cfg)
		if _, ok := w.CompleteLineRecord(); ok {
			t.Errorf("incomplete record accepted %q", s)
		}
	}
	w.Reset(cfg)
	w.FeedChunk([]byte("first\r\n"))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte("second\r\n"))
	w.Finish()
	if _, ok := w.CompleteLineRecord(); ok {
		t.Error("layout crossed a field")
	}
	cfg.Budget.MaxInputBytes = 5
	w.Scan([]byte("a\r\nb\r\nc"), cfg)
	if _, ok := w.CompleteLineRecord(); ok || !w.Status.IsIncomplete() {
		t.Error("truncated prefix certified")
	}
}

func TestLineRecordOpeningSurvivesSymbolReuse(t *testing.T) {
	w := NewWorkspace()
	const suffix = "\r\none two three four five six seven eight nine ten eleven twelve\r\nthirteen fourteen fifteen sixteen seventeen"
	for _, head := range []string{"Sample", "Another"} {
		w.Scan([]byte(head+suffix), DefaultConfig())
		r, ok := w.CompleteLineRecord()
		if !ok || !r.OpeningIs(head) || r.OpeningIs("sixteen") || r.OpeningIs("") || w.IdentifierIs(r.Line(0)[0], head) {
			t.Fatalf("first word must survive slot replacement only in the record proof")
		}
	}
	for _, head := range []string{"", "12", strings.Repeat("x", MaxVerifySpanBytes+1)} {
		w.Scan([]byte(head+suffix), DefaultConfig())
		if r, ok := w.CompleteLineRecord(); ok && (r.OpeningIs(head) || r.OpeningIs("Another")) {
			t.Fatal("unverified or stale record head")
		}
	}
}

func TestLineRecordPartialRotationIsReadOnly(t *testing.T) {
	const s = "Lead marker\r\none two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen"
	w := NewWorkspace()
	for i := 0; i <= len(s); i++ {
		w.Reset(DefaultConfig())
		w.FeedChunk([]byte(s[:i]))
		w.FeedChunk([]byte(s[i:]))
		w.InsertTransportBoundary()
		w.Finish()
		r, ok := w.CompleteLineRecord()
		if !ok || !r.OpeningIs("Lead") || !w.IdentifierIs(r.Line(0)[1], "marker") || w.IdentifierIs(r.Line(0)[0], "Lead") || w.IdentifierIs(r.Line(1)[14], "fifteen") || w.lanes[0].symbolCount != 0 {
			t.Fatalf("partial rotation at byte %d", i)
		}
	}
	w.Reset(DefaultConfig())
	w.FeedChunk([]byte(s))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte("marker"))
	w.Finish()
	if _, ok := w.CompleteLineRecord(); ok {
		t.Fatal("reused partial record across fields")
	}
}
