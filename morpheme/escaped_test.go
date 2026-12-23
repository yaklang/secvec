package morpheme

import (
	"net/url"
	"testing"
)

func TestEscapedOperandOwnership(t *testing.T) {
	w := NewWorkspace()
	const value = "size%20%EF%BC%91"
	const line = "Read /page?name="
	const tail = " V/1.1\r\nPeer: label.test\r\n\r\n"
	for _, outer := range []bool{false, true} {
		before, operand, after := line, url.QueryEscape(value), tail
		cfg := DefaultConfig()
		if outer {
			before, operand, after = url.QueryEscape(before), url.QueryEscape(operand), url.QueryEscape(after)
			cfg.Mode, cfg.DeclaredOnly = ModeForm, true
		}
		raw := []byte(before + operand + after)
		w.Scan(raw, cfg)
		base := w.ProjectVector()
		for i := 0; i <= len(raw); i++ {
			w.Reset(cfg)
			w.ObserveEscapedOperand()
			w.FeedChunk(raw[:i])
			w.FeedChunk(raw[i:])
			w.Finish()
			r, v, ok := w.EscapedSection()
			if !ok || r.Len() != 3 || !v.Nested || string(v.Bytes) != value ||
				int(v.RawStart) != len(before) || int(v.RawEnd) != len(before)+len(operand) ||
				v.Transform&TransformURLPercent == 0 || base != w.ProjectVector() {
				t.Fatalf("outer=%v cut=%d section=%d operand=%+v status=%x", outer, i, r.Len(), v, w.Status)
			}
		}
	}
	w.Reset(DefaultConfig())
	w.ObserveEscapedOperand()
	w.FeedChunk([]byte(line + "value%2"))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte("0label" + tail))
	w.Finish()
	if _, _, ok := w.EscapedSection(); ok {
		t.Fatal("crossed a field")
	}
}
func TestEscapedOperandRejectsPartialTerm(t *testing.T) {
	w := NewWorkspace()
	for _, term := range []string{"plain", "a%2", "%XZvalue", "a%GG%20b", "a%00b", "a%20&n=value", "a%20b#c", "a%20b?u", "a%20b\nline"} {
		w.Reset(DefaultConfig())
		w.ObserveEscapedOperand()
		w.FeedChunk([]byte("Read /?key=" + term + " V/1.1\r\n\r\n"))
		w.Finish()
		if _, _, ok := w.EscapedSection(); ok {
			t.Errorf("accepted %q", term)
		}
	}
	cfg := DefaultConfig()
	cfg.Budget.MaxParallelCandidates = 1
	w.Reset(cfg)
	w.ObserveEscapedOperand()
	if !w.Status.HasOverflow() {
		t.Fatal("ignored candidate budget")
	}
}

func TestEscapedOperandLimits(t *testing.T) {
	w := NewWorkspace()
	cfg := DefaultConfig()
	buf := []byte("Read /?key=field%20name V/1.1\r\n\r\n")
	if n := testing.AllocsPerRun(50, func() {
		w.Reset(cfg)
		w.ObserveEscapedOperand()
		w.FeedChunk(buf)
		w.Finish()
		if _, _, ok := w.EscapedSection(); !ok {
			panic("missing assignment")
		}
	}); n != 0 {
		t.Errorf("unexpected allocation count %v", n)
	}
	w.Reset(cfg)
	w.FeedChunk(buf)
	w.Finish()
	if _, _, ok := w.EscapedSection(); ok {
		t.Fatal("stale observer after reset")
	}
	cfg.Budget.MaxDecodeBytes = 4
	w.Reset(cfg)
	w.ObserveEscapedOperand()
	w.FeedChunk(buf)
	w.Finish()
	if !w.Status.HasOverflow() || !w.Status.IsIncomplete() {
		t.Fatal("ignored byte limit")
	}
	if _, _, ok := w.EscapedSection(); ok {
		t.Fatal("truncated value accepted")
	}
}
