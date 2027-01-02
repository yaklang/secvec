//go:build minirehs_regions && secvec_value_cache

package secvec_tests

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/featureplan"
	"github.com/yaklang/secvec/internal/fieldpool"
)

func TestValueMemoCollisions(t *testing.T) {
	var values []fieldpool.Key
	var c fieldpool.Memo
	const a, b, x = "feature.11111111.enabled", "feature.22222222.enabled", "feature.33333333.enabled"
	if fieldpool.Bucket([]byte(a)) != fieldpool.Bucket([]byte(b)) || fieldpool.Bucket([]byte(a)) != fieldpool.Bucket([]byte(x)) {
		t.Fatal("expected a three-way collision")
	}
	check := func(s string, loc secvec.ParamLocation, reserve, hit bool) int {
		i := len(values)
		key := fieldpool.Key{Location: string(loc), Value: []byte(s)}
		values = append(values, key)
		r, h := c.Lookup(i, key, func(j int) fieldpool.Key { return values[j] })
		if reserve != r || hit != h {
			t.Fatalf("field %d: reserve=%t hit=%t", i, r, h)
		}
		return i
	}
	check(a, secvec.LocQuery, false, false)
	check(b, secvec.LocQuery, false, false)
	i := check(a, secvec.LocQuery, true, false)
	check(a, secvec.LocQuery, false, false)
	j := check(b, secvec.LocQuery, true, false)
	check(x, secvec.LocQuery, false, false)
	for _, field := range []int{i, j} {
		slot, hit := c.Consume(field)
		_, refs, _ := c.Row(slot)
		if slot < 0 || hit || refs != 0 {
			t.Fatalf("pin at %d", field)
		}
		s := ragel.StreamStats{ValidUTF8: true, BytesTotal: len(a)}
		var v secvec.PVec2x
		v[0] = float32(field)
		value := fieldpool.Prefix{Window: s.SyntaxWindow}
		copy(value.Vector[:], v[:88])
		c.Store(slot, value, false)
		value.Vector[0] = 0
		v[0] = 0
		row, _, ready := c.Row(slot)
		if !ready || row.Vector[0] != float32(field) {
			t.Fatal("lost independent projection")
		}
	}
	ia := check(a, secvec.LocQuery, true, true)
	ib := check(b, secvec.LocQuery, true, true)
	check(x, secvec.LocQuery, false, false)
	check(a, secvec.LocCookie, false, false)
	ic := check(a, secvec.LocQuery, true, true)
	for _, field := range []int{ia, ib, ic} {
		slot, hit := c.Consume(field)
		row, _, ready := c.Row(slot)
		if !hit || !ready || slot < 0 || row.Vector[0] != map[int]float32{ia: float32(i), ib: float32(j), ic: float32(i)}[field] {
			t.Fatalf("incorrect hit %d", field)
		}
	}
	check(x, secvec.LocQuery, false, false)
	c.Reset()
	checkClearedMemo(t, &c)
}

func checkClearedMemo(t *testing.T, c *fieldpool.Memo) {
	t.Helper()
	s := c.Status()
	if !s.MetadataClear {
		t.Fatal("frame metadata retained")
	}
	if !s.ValuesClear {
		t.Fatal("retained projection page")
	}
}

func TestValueMemoPageReuse(t *testing.T) {
	var c fieldpool.Memo
	capacity := c.Status().Capacity
	if capacity != 512 {
		t.Fatal(capacity)
	}
	for _, n := range []int{0, 1, 31, 32, 33, 511, 512, 2} {
		for i := 0; i < n; i++ {
			s := i * 313 % capacity
			for j := 0; j < 3; j++ {
				var v fieldpool.Prefix
				v.Vector[0] = float32(i + 1)
				c.Store(s, v, false)
			}
			if row, _, ok := c.Row(s); !ok || row.Vector[0] != float32(i+1) || c.Status().Occupied != i+1 {
				t.Fatalf("position for %d", i)
			}
		}
		c.Reset()
		checkClearedMemo(t, &c)
	}
}

func TestValueMemoObservations(t *testing.T) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w, independent secvec.HTTPRegionWorkspace
	defer w.Close()
	defer independent.Close()
	err = independent.SetSelectionProbe(&secvec.HTTPSelectionProbe{Selection: ragel.RegionSelection{MaxK: 8}, Visit: func(secvec.HTTPSelectionSample) {}})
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
			status := w.ReuseStatus()
			if turn == 0 && !featureplan.Eager && !status.SharingEnabled && (!status.MemoAllocated || status.MemoPages == 0) {
				t.Fatal("projection was never cached")
			}
			if !status.MemoMetadataClear || !status.MemoValuesClear {
				t.Fatal("field retained")
			}
			if independent.ReuseStatus().MemoAllocated {
				t.Fatal("selection probe admitted a field")
			}
		}
	}
}

func TestValueMemoNeedsLiveStats(t *testing.T) {
	var c fieldpool.Memo
	st := ragel.StreamStats{ValidUTF8: true, BytesTotal: 12, Alphas: 11}
	st.Freq['.'] = 1
	// No action chain or other context is present in this fixture.
	live := (secvec.NeutralRank{Location: secvec.LocQuery, Width: len("letters.only")}).Matches(&st)
	if !live {
		t.Fatal("test requires a live neutral-rank exception")
	}
	c.Store(0, fieldpool.Prefix{}, live)
	if _, _, ready := c.Row(0); ready {
		t.Fatal("cached a rank exception requiring live chain words")
	}
}
