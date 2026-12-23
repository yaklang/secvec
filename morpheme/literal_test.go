package morpheme

import (
	"strings"
	"testing"
)

func TestLiteralBindingOwnership(t *testing.T) {
	w := NewWorkspace()
	for _, v := range []string{"<Note data-key=\"size: layout(measure(3))\">x</Note>", "<Note data-key='size: layout(measure(3))'>", "%3CNote%20data-key%3D%22size%3A%20layout(measure(3))%22%3E"} {
		s := []byte(v)
		for i := 0; i <= len(s); i++ {
			w.Reset(DefaultConfig())
			w.FeedChunk(s[:i])
			w.FeedChunk(s[i:])
			w.Finish()
			b := w.EffectiveLiteralBindings()
			if len(b) != 1 || !b[0].ElementIs("note") || !b[0].KeyIs("data-key") || b[0].KeyIs("key") || b[0].ElementStart != 0 || b[0].ElementEnd <= b[0].RawEnd || int(b[0].RawStart) != strings.Index(v, "data-key") {
				t.Fatalf("%d %q: got %d bindings, status %v", i, v, len(b), w.Status)
			}
			x := &b[0].Value
			if x.Len() != 9 || !x.WordIs(0, "size") || x.Punct(1) != ':' || x.Joined(2) || !x.WordIs(4, "measure") || !x.Joined(5) || x.Punct(8) != ')' || x.WordIs(9, "") || x.Word(-1) {
				t.Fatalf("split %d %q length %d", i, v, x.Len())
			}
		}
	}
}
func TestLiteralBindingIsolation(t *testing.T) {
	w := NewWorkspace()
	for _, v := range []string{"item key='value'>", "<n key='value'", "<n key==\"name\">", "<n x:key='value'>", "<n key='val\\ue'>", "<n key='" + strings.Repeat("w", MaxVerifySpanBytes+1) + "'>"} {
		w.Scan([]byte(v), DefaultConfig())
		for _, b := range w.EffectiveLiteralBindings() {
			if b.ElementEnd > 0 && b.KeyIs("key") {
				t.Errorf("loose owner %q", v)
			}
		}
	}
	s := []byte("<n key='value'>")
	for i := 1; i < len(s); i++ {
		w.Reset(DefaultConfig())
		w.FeedChunk(s[:i])
		w.InsertTransportBoundary()
		w.FeedChunk(s[i:])
		w.Finish()
		for _, b := range w.EffectiveLiteralBindings() {
			if b.ElementEnd > 0 {
				t.Errorf("field join %d", i)
			}
		}
	}
}
