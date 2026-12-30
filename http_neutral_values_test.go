//go:build minirehs_regions && secvec_value_cache

package secvec

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/featureplan"
)

func TestValueMemoCollisions(t *testing.T) {
	var w HTTPRegionWorkspace
	var c valueMemo
	const a, b, x = "feature.11111111.enabled", "feature.22222222.enabled", "feature.33333333.enabled"
	if valueBucket([]byte(a)) != valueBucket([]byte(b)) || valueBucket([]byte(a)) != valueBucket([]byte(x)) {
		t.Fatal("expected a three-way collision")
	}
	check := func(s string, loc ParamLocation, reserve, hit bool) int {
		i := len(w.views.fields)
		w.views.fields = append(w.views.fields, httpFieldMeta{component: httpValueOnly})
		w.frame.batch.slots = append(w.frame.batch.slots, httpParamRef{loc: loc, value: s})
		w.frame.batch.rawSlices = append(w.frame.batch.rawSlices, []byte(s))
		r, h := c.lookup(&w, i, []byte(s))
		if reserve != r || hit != h {
			t.Fatalf("field %d: reserve=%t hit=%t", i, r, h)
		}
		return i
	}
	check(a, LocQuery, false, false)
	check(b, LocQuery, false, false)
	i := check(a, LocQuery, true, false)
	check(a, LocQuery, false, false)
	j := check(b, LocQuery, true, false)
	check(x, LocQuery, false, false)
	for _, field := range []int{i, j} {
		slot, hit := c.consume(field)
		if slot < 0 || hit || c.entries[slot].refs != 0 {
			t.Fatalf("pin at %d", field)
		}
		s := ragel.StreamStats{ValidUTF8: true, BytesTotal: len(a)}
		var v PVec2x
		v[0] = float32(field)
		c.rememberCore(&w, field, slot, &s, &v, nil, neutralRankedField(w.frame.batch.slots[field], &w.views.fields[field], &s, w.embed.sc))
		v[0] = 0
		if !c.entries[slot].ready || c.prefix(slot).prefix[0] != float32(field) {
			t.Fatal("lost independent projection")
		}
	}
	ia := check(a, LocQuery, true, true)
	ib := check(b, LocQuery, true, true)
	check(x, LocQuery, false, false)
	check(a, LocCookie, false, false)
	ic := check(a, LocQuery, true, true)
	for _, field := range []int{ia, ib, ic} {
		slot, hit := c.consume(field)
		if !hit || slot < 0 || c.prefix(slot).prefix[0] != map[int]float32{ia: float32(i), ib: float32(j), ic: float32(i)}[field] {
			t.Fatalf("incorrect hit %d", field)
		}
	}
	check(x, LocQuery, false, false)
	c.reset()
	checkClearedMemo(t, &c)
}

func checkClearedMemo(t *testing.T, c *valueMemo) {
	t.Helper()
	if *c != (valueMemo{pages: c.pages}) {
		t.Fatal("frame metadata retained")
	}
	for i, page := range c.pages {
		if page != nil && *page != ([valuePageSize]valuePrefix{}) {
			t.Fatalf("retained projection page %d", i)
		}
	}
}

func TestValueMemoPageReuse(t *testing.T) {
	var c valueMemo
	for _, n := range []int{0, 1, 31, 32, 33, 511, 512, 2} {
		for i := 0; i < n; i++ {
			s := i * 313 % len(c.entries)
			for j := 0; j < 3; j++ {
				c.save(s).prefix[0] = float32(i + 1)
			}
			if c.prefix(s).prefix[0] != float32(i+1) || int(c.count) != i+1 {
				t.Fatalf("position for %d", i)
			}
		}
		c.reset()
		checkClearedMemo(t, &c)
	}
}

func TestValueMemoObservations(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w, independent HTTPRegionWorkspace
	defer w.Close()
	defer independent.Close()
	err = independent.SetSelectionProbe(&HTTPSelectionProbe{Selection: ragel.RegionSelection{MaxK: 8}, Visit: func(HTTPSelectionSample) {}})
	if err != nil {
		t.Fatal(err)
	}
	for turn, values := range [][]string{
		{"feature.11111111.enabled", "feature.22222222.enabled", "green-shirt/large", "green-shirt.small"},
		{"feature.11111111.enabled", "feature.22222222.enabled", "feature.33333333.enabled"},
		{"letters.only", "some-characters", "more_characters", "orderedwords"},
		{"blue+shirt%20XL", "red%2520hat", "red%00shoe", "item%zz", "bag:green", "bag%80brown"},
		{"blue item", "small+box", strings.Repeat("z", 65), "label/blue-1", "09"},
	} {
		var b strings.Builder
		b.WriteString("GET /store?")
		for j := 0; j < 129; j++ {
			if j != 0 {
				b.WriteByte('&')
			}
			n := j % len(values)
			if j >= 16 && j < 48 {
				n = 0
			}
			fmt.Fprintf(&b, "entry%d=%s", j, values[n])
		}
		b.WriteString(" HTTP/1.1\r\nHost: test.invalid\r\n\r\n")
		raw := []byte(b.String())
		for _, k := range []int{1, 4, 128} {
			cfg.Selection = ragel.RegionSelection{MinK: 1, MaxK: k}
			got, tr, sp, e := d.DetectSpanTraceInto(raw, cfg, nil, &w, nil, nil)
			want, tr2, sp2, e2 := d.DetectSpanTraceInto(raw, cfg, nil, &independent, nil, nil)
			if e != nil || e2 != nil || !reflect.DeepEqual(got, want) || !reflect.DeepEqual(tr, tr2) || !reflect.DeepEqual(sp, sp2) {
				t.Fatalf("request %d, K=%d: %v %v", turn, k, e, e2)
			}
			if turn == 0 && !featureplan.Eager && !reuseHTTPValues && (w.neutral == nil || w.neutral.pages[0] == nil) {
				t.Fatal("projection was never cached")
			}
			if w.neutral != nil {
				checkClearedMemo(t, w.neutral)
			}
			if independent.neutral != nil {
				t.Fatal("selection probe admitted a field")
			}
		}
	}
}

func TestValueMemoNeedsLiveStats(t *testing.T) {
	var c valueMemo
	var w HTTPRegionWorkspace
	w.embed.sc = new(ragel.Scratch)
	w.frame.batch.slots = []httpParamRef{{loc: LocQuery, value: "letters.only"}}
	w.views.fields = []httpFieldMeta{{component: httpValueOnly}}
	st := ragel.StreamStats{ValidUTF8: true, BytesTotal: 12, Alphas: 11}
	st.Freq['.'] = 1
	ranked := neutralRankedField(w.frame.batch.slots[0], &w.views.fields[0], &st, w.embed.sc)
	if !ranked {
		t.Fatal("test requires a live neutral-rank exception")
	}
	c.rememberCore(&w, 0, 0, &st, &PVec2x{}, nil, ranked)
	if c.entries[0].ready {
		t.Fatal("cached a rank exception requiring live chain words")
	}
}
