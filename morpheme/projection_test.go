package morpheme

import (
	"reflect"
	"strings"
	"testing"
)

func TestProjectionContinuity(t *testing.T) {
	cfg := DefaultConfig()
	w := NewWorkspace()
	for _, v := range []string{"18) UNION SELECT region,city FROM places--", "滞留 ＳＥＬＥＣＴ * FROM records WHERE k=2", "ſelect 12,9--", "SELECT * from cars WHERE cost=82", "2) UNION SELECT id,name FROM shop.items WHERE active=current()--"} {
		raw := []byte(v)
		w.Scan(raw, cfg)
		got := append([]Projection(nil), w.EffectiveProjections()...)
		if len(got) != 1 || got[0].RawEnd != uint32(len(raw)) || !got[0].Source && !got[0].List {
			t.Errorf("incomplete %s %+v", v, got)
			continue
		}
		for i := 0; i <= len(raw); i++ {
			w.Reset(cfg)
			w.FeedChunk(raw[:i])
			w.FeedChunk(raw[i:])
			w.Finish()
			if !reflect.DeepEqual(w.EffectiveProjections(), got) {
				t.Fatalf("%s split %d: %+v want %+v", v, i, w.EffectiveProjections(), got)
			}
		}
	}
}

func TestProjectionBoundaries(t *testing.T) {
	w := NewWorkspace()
	w.Reset(DefaultConfig())
	w.FeedChunk([]byte("8) union"))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte("select *"))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte("from values --"))
	w.Finish()
	p := w.EffectiveProjections()
	if len(p) != 1 || p[0].Source || p[0].Connector || p[0].Terminated || p[0].FieldID == 0 {
		t.Errorf("cross-field join %+v", p)
	}
	for _, s := range []string{"select * from", "select x,", "select name from t where a="} {
		w.Scan([]byte(s), DefaultConfig())
		p = w.EffectiveProjections()
		if len(p) != 1 || p[0].Predicate || p[0].List || int(p[0].RawEnd) >= len(s) {
			t.Errorf("incomplete %q %+v", s, p)
		}
	}
	const tail = "select a,b from places where x=7"
	s := strings.Repeat("note ", 4400) + tail + strings.Repeat(" note", 2700)
	w.Scan([]byte(s), DefaultConfig())
	p = w.EffectiveProjections()
	if len(p) != 1 || s[p[0].RawStart:p[0].RawEnd] != tail || !p[0].Predicate || !p[0].Source || !p[0].List {
		t.Errorf("wrong local span %+v", p)
	}
}
