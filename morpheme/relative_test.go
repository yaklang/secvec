package morpheme

import (
	"net/url"
	"strings"
	"testing"
)

func TestCompleteRelativePath(t *testing.T) {
	w := NewWorkspace()
	const tree = "..∕..∕pages∕intro.txt"
	for _, v := range []struct {
		s      string
		mode   InputMode
		compat bool
	}{
		{tree, ModePayload, true},
		{strings.ReplaceAll(tree, "∕", "/"), ModePayload, false},
		{strings.ReplaceAll(tree, "∕", "＼"), ModeHTTPField, true},
		{url.QueryEscape(tree), ModeForm, true},
		{strings.ReplaceAll(tree, "∕", "\\u2044"), ModeJSON, true},
	} {
		cfg := DefaultConfig()
		cfg.Mode, cfg.DeclaredOnly = v.mode, v.mode != ModePayload
		raw := []byte(v.s)
		check := func() {
			w.Reset(cfg)
			for i := range raw {
				w.FeedChunk(raw[i : i+1])
			}
			if cfg.DeclaredOnly {
				w.InsertTransportBoundary()
			}
			w.Finish()
			p, ok := w.CompleteRelativePath()
			if !ok || p.Names != 2 || p.Parents != 2 || p.RawStart != 0 || int(p.RawEnd) != len(raw) || (p.SeparatorTransform&TransformUnicodeCompat != 0) != v.compat {
				t.Fatalf("mode %d status %v path %+v", v.mode, w.Status, p)
			}
		}
		check()
		if n := testing.AllocsPerRun(32, check); n != 0 {
			t.Fatalf("allocations %g", n)
		}
	}
	for _, s := range []string{"image_001.png", "pages/intro", "one..∕two∕three", "..∕ ..∕pages∕intro", "..∕..∕pages∕", "..∕..∕pages∕index.", "..∕..∕pa\u200bges∕intro", "..∕..∕pages∕intro#note", "..∕..∕pages∕..∕intro", "..∕..∕pages∕intro..txt", "..∕..∕pages∕intro+item", "..∕..∕pages∕intro more", "..∕..∕.∕intro", "..∕..∕pages＼intro"} {
		w.Scan([]byte(s), DefaultConfig())
		if _, ok := w.CompleteRelativePath(); ok {
			t.Errorf("ambiguous %q", s)
		}
	}
	w.Reset(DefaultConfig())
	w.FeedChunk([]byte("..∕..∕"))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte("pages∕intro"))
	w.Finish()
	if _, ok := w.CompleteRelativePath(); ok {
		t.Fatal("bridged two fields")
	}
}
