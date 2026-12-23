package morpheme

import (
	"reflect"
	"strings"
	"testing"
)

func TestTextTransferSingleField(t *testing.T) {
	a, b := NewWorkspace(), NewWorkspace()
	for _, tc := range []struct {
		s    string
		mode InputMode
		kind TextTransform
	}{
		{"b3lociBmeGw=", ModePayload, Base64ThenROT13},
		{"Lzk1MFOmn3x=", ModePayload, ROT13ThenBase64},
		{"b3lociBmeGw%3D", ModeForm, Base64ThenROT13},
		{"b3lociBmeGw%3d", ModeQuery, Base64ThenROT13},
		{`Lzk1MFOmn3x\u003d`, ModeJSON, ROT13ThenBase64},
	} {
		data := []byte(tc.s)
		cfg := DefaultConfig()
		cfg.Mode = tc.mode
		cfg.DeclaredOnly = tc.mode != ModePayload
		for i := 0; i <= len(data); i++ {
			for _, w := range []*Workspace{a, b} {
				w.Reset(cfg)
				if w == a {
					w.ObserveTextTransfer()
				}
				w.FeedChunk(data[:i])
				w.FeedChunk(data[i:])
				if _, kind := w.TextTransfer(); kind != 0 {
					t.Fatal("premature result")
				}
				if cfg.DeclaredOnly {
					w.InsertTransportBoundary()
				}
				w.Finish()
			}
			if text, kind := a.TextTransfer(); string(text) != "blue sky" || kind != tc.kind {
				t.Fatalf("mode %d split %d got %q kind %d", tc.mode, i, text, kind)
			}
			if _, kind := b.TextTransfer(); kind != 0 {
				t.Fatal("unexpected opt-in")
			}
			if a.Status != b.Status || a.Ledger != b.Ledger || a.ProjectVector() != b.ProjectVector() || !reflect.DeepEqual(a.EffectiveAtomsForCheck(), b.EffectiveAtomsForCheck()) {
				t.Fatal("hypothesis affected native evidence")
			}
		}
	}
}

func TestTextTransferRejectsDamagedOrMixed(t *testing.T) {
	w := NewWorkspace()
	const src = "b3lociBmeGw="
	for _, v := range []string{"abc", src[:len(src)-1], src + "=", src + src, "b3lociBmeGx=", " b3lociBmeGw=", "b3lo\nciBmeGw=", "AAECAwQF", "b3lociBmeGw%3D", strings.Repeat("YWFh", MaxTransferToken/4+1)} {
		w.Reset(DefaultConfig())
		w.ObserveTextTransfer()
		w.FeedChunk([]byte(v))
		w.Finish()
		if text, kind := w.TextTransfer(); kind != 0 {
			t.Errorf("accepted %.22q as %.22q", v, text)
		}
	}
	for i := 0; i < len(src); i++ {
		w.Reset(DefaultConfig())
		w.ObserveTextTransfer()
		w.FeedChunk([]byte(src[:i]))
		w.InsertTransportBoundary()
		w.FeedChunk([]byte(src[i:]))
		w.Finish()
		if _, kind := w.TextTransfer(); kind != 0 {
			t.Fatal("reassembled unrelated fields")
		}
	}
	cfg := DefaultConfig()
	cfg.Budget.MaxInputBytes = uint32(len(src))
	w.Reset(cfg)
	w.ObserveTextTransfer()
	w.FeedChunk([]byte(src + "X"))
	w.Finish()
	if _, kind := w.TextTransfer(); kind != 0 || !w.Status.HasOverflow() {
		t.Fatal("promoted truncated prefix")
	}
}

func TestTextTransferBudget(t *testing.T) {
	w := NewWorkspace()
	for _, budget := range []func(*ResourceBudget){
		func(b *ResourceBudget) { b.MaxDecodeBytes = 2 },
		func(b *ResourceBudget) { b.MaxDerivedViews = 0 },
		func(b *ResourceBudget) { b.MaxParallelCandidates = 1 },
	} {
		cfg := DefaultConfig()
		budget(&cfg.Budget)
		w.Reset(cfg)
		w.ObserveTextTransfer()
		w.FeedChunk([]byte("b3lociBmeGw="))
		w.Finish()
		if b, _ := w.TextTransfer(); b != nil || !w.Status.HasOverflow() {
			t.Fatal("failed to report transfer budget")
		}
	}
}
