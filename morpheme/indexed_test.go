package morpheme

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestIndexedWrites(t *testing.T) {
	w := NewWorkspace()
	for _, tc := range []struct {
		prefix, pair, suffix string
		slot                 int
	}{
		{"", "color[]=blue&color[0]=red", "", 0},
		{"color=blue&", "color[]=red&color[0]=rose", "", 0},
		{"", "n[12]=21&n[12]=22", "", 12},
		{"filter=n&list[]=river&", "list[]=stone&list[1]=road", "&n=2", 1},
		{"mark[5]=oak&", "mark[]=tree&mark[6]=elm", "", 6},
		{"a[]=1&", "b[]=9&a[]=2&b[0]=4", "&c=3", 0},
		{"", "fav_tag[]=v1_3&fav_tag[]=v1_6&fav_tag[0]=v2_0", "", 0},
	} {
		for _, mode := range []InputMode{ModePayload, ModeForm, ModeQuery, ModeJSON, ModeHTTPField} {
			cfg := DefaultConfig()
			cfg.Mode = mode
			cfg.DeclaredOnly = mode != ModePayload
			encode := func(s string) string {
				switch mode {
				case ModeForm, ModeQuery:
					return url.QueryEscape(s)
				case ModeJSON:
					b, _ := json.Marshal(s)
					return string(b[1 : len(b)-1])
				}
				return s
			}
			pre, pair, post := encode(tc.prefix), encode(tc.pair), encode(tc.suffix)
			raw := []byte(pre + pair + post)
			for i := 0; i <= len(raw); i++ {
				w.Reset(cfg)
				w.FeedChunk(raw[:i])
				w.FeedChunk(raw[i:])
				if cfg.DeclaredOnly {
					w.InsertTransportBoundary()
				}
				w.Finish()
				x, ok := w.IndexedRewrite()
				if !ok || int(x.Slot) != tc.slot || int(x.RawStart) != len(pre) || int(x.RawEnd) != len(pre)+len(pair) || x.RawStart >= x.ReplacementStart || x.ReplacementStart >= x.RawEnd {
					t.Errorf("mode=%d pair=%s split=%d ok=%v result=%+v status=%d", mode, tc.pair, i, ok, x, w.Status)
					break
				}
			}
		}
	}
}

func TestIndexedWriteRequiresCompleteIdentity(t *testing.T) {
	w := NewWorkspace()
	for _, v := range []string{
		"color[]=blue&color[]=red", "color[]=blue&color[1]=red", "color[]=blue&color[0]=blue",
		"color[0]=blue&color[]=red", "color[]=blue&shade[0]=red", "color[]=blue&Color[0]=red",
		"color[]=blue&color[00]=red", "color[]=blue&color[-1]=red", "color[]=blue&color[+0]=red",
		"color[]=blue&color[0]=red&", "color[]=blue&color[0]=red more", "color[]=blue& color[0]=red",
		"color[]=blue&color[0]==red", "color[]=blue&color[0]=", "color[]=blue&color[0]=red\n",
		"color[]=blue&color[0]=red&color=green", "color=blue&color[]=red&color[1]=rose", "option[shade]=blue&option[Shade]=red", "option[shade]=blue&option[shade]=blue", "option[01]=a&option[01]=b", "option[a]=b&option[1]=c",
		"color[]=blue&color[0]=red" + strings.Repeat("&a=1", MaxRetainedAtoms),
		strings.Repeat("x", MaxVerifySpanBytes+1) + "[]=blue&" + strings.Repeat("x", MaxVerifySpanBytes+1) + "[0]=red",
		"color[]=blue&color[0]=red&z[]=1&outside",
		"color[]=blue&color[0]=red%00", "color[]=blue&color[0]=red" + strings.Repeat("&a[]=1", MaxRetainedAtoms),
	} {
		w.Scan([]byte(v), DefaultConfig())
		if _, ok := w.IndexedRewrite(); ok {
			t.Errorf("unexpected pair for %.75q", v)
		}
	}
	for _, pair := range [][2]string{{"color[]=blue&", "color[0]=red"}, {"color[]=blue&color[0]=red", "x=9"}, {"", "color[]=blue&color[0]=red"}} {
		w.Reset(DefaultConfig())
		w.FeedChunk([]byte(pair[0]))
		w.InsertTransportBoundary()
		w.FeedChunk([]byte(pair[1]))
		w.Finish()
		if _, ok := w.IndexedRewrite(); ok {
			t.Fatal("binding across fields")
		}
	}
}

func TestIndexOrderBoundsAndIdentity(t *testing.T) {
	var order IndexOrder
	for i, v := range []struct {
		owner uint8
		kind  IndexKind
		index uint32
		old   int
		valid bool
	}{
		{0, IndexScalar, 0, -1, false}, {1, IndexMember, 0, -1, false}, {MaxSymbolSlots + 1, IndexExplicit, 0, -1, false}, {1, IndexExplicit, 1 << 31, -1, false},
		{1, IndexMember, 1, -1, true}, {1, IndexExplicit, 1, -1, true}, {2, IndexMember, 1, -1, true},
		{1, IndexMember, 1, 4, true}, {1, IndexExplicit, 1, 5, true}, {2, IndexMember, 1, 6, true},
		{1, IndexAppend, 0, -1, true}, {1, IndexExplicit, 2, 10, true}, {1, IndexScalar, 0, -1, false},
	} {
		if prev, ok := order.Record(v.owner, v.kind, v.index, i); ok != v.valid || prev != v.old {
			t.Errorf("step %d prev=%d valid=%t", i, prev, ok)
		}
	}
}

func TestScalarRebindingsRemainFieldLocal(t *testing.T) {
	w := NewWorkspace()
	const field = "lang=fr&color=red&page=4&color=blue&item=1&item=0"
	for _, mode := range []InputMode{ModePayload, ModeForm, ModeQuery, ModeJSON} {
		cfg := DefaultConfig()
		cfg.Mode = mode
		cfg.DeclaredOnly = mode != ModePayload
		wire := field
		if mode == ModeQuery || mode == ModeForm {
			wire = url.QueryEscape(field)
		}
		for j := 0; j <= len(wire); j++ {
			w.Reset(cfg)
			w.FeedChunk([]byte(wire[:j]))
			w.FeedChunk([]byte(wire[j:]))
			if cfg.DeclaredOnly {
				w.InsertTransportBoundary()
			}
			w.Finish()
			got := w.AssignmentRewrites()
			if got.ScalarCount() != 2 || got.Indexed.RawEnd != 0 {
				t.Fatalf("mode=%d split=%d count=%d", mode, j, got.ScalarCount())
			}
			for i, want := range [][3]string{{"color", "red", "blue"}, {"item", "1", "0"}} {
				key, older, newer := got.Scalar(i)
				for q, a := range []Atom{key, older, newer} {
					b, n := w.AssignmentValue(a)
					if string(b[:n]) != want[q] {
						t.Fatalf("value %d/%d mode=%d", i, q, mode)
					}
				}
			}
		}
	}
	for _, s := range []string{"x=1&x=1", "x=1&X=2", "x=1&x=2&x[]=z", "x=1&x=2&open", "x=1&x=2&&y=7", "x=01&x=1", "x=1&x=2&", "x=1&x=2%00"} {
		w.Scan([]byte(s), DefaultConfig())
		list := w.AssignmentRewrites()
		if list.ScalarCount() != 0 {
			t.Errorf("invalid pair from %q", s)
		}
	}
	w.Reset(DefaultConfig())
	w.FeedChunk([]byte("x=one&"))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte("x=two"))
	w.Finish()
	list := w.AssignmentRewrites()
	if list.ScalarCount() != 0 {
		t.Error("scalar evidence spanned two fields")
	}
}
