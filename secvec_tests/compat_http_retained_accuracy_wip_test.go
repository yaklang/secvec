//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"fmt"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/featureplan"
	"reflect"
	"strings"
	"testing"
)

func TestRetainedProjectionSlotReuse(t *testing.T) {
	m, cfg := multiDefaults(t)
	var lazy, eager secvec.HTTPRegionWorkspace
	defer lazy.Close()
	defer eager.Close()
	if err := eager.SetSelectionProbe(&secvec.HTTPSelectionProbe{Selection: ragel.RegionSelection{MaxK: 4}, Visit: func(secvec.HTTPSelectionSample) {}}); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString("GET /?")
	for j := 0; j < 96; j++ {
		if j > 0 {
			b.WriteByte('&')
		}
		fmt.Fprintf(&b, "id%d=%018d", j, j*j*31)
	}
	base := b.String()
	const end = " HTTP/1.1\r\nHost: example.invalid\r\n\r\n"
	cases := [][]byte{
		[]byte(base + end),
		[]byte(base + strings.Repeat("&z=one%20two&z=abc123&z=alpha%00delta", 18) + end),
		[]byte("GET /?x=1" + end),
		[]byte(base + "&z=" + strings.Repeat("A", 255) + "&u=" + strings.Repeat("B", 256) + "&w=" + strings.Repeat("c", 257) + end),
	}
	b.Reset()
	b.WriteString("GET /?")
	for i := 0; i < 104; i++ {
		if i != 0 {
			b.WriteByte('&')
		}
		size := []int{5, 17, 24, 63, 64, 65, 95, 96, 127, 128, 129, 132, 22}[i%13]
		fmt.Fprintf(&b, "key%d=%s", i, strings.Repeat(fmt.Sprintf("Note.%02d-", i), size/8+1)[:size])
	}
	cases = append(cases, []byte(b.String()+strings.Repeat("&extra=blue%20please&x=Z3JlZW4gYmFza2V0IGxpc3Q=", 8)+end))
	b.Reset()
	b.WriteString("GET /?")
	for i := 1; i <= 32; i++ {
		fmt.Fprintf(&b, "id%d=%08x-0123-4567-89ab-0123456789AB&h%d=%0*X&", i, i, i, []int{32, 40, 64}[i%3], i*149)
	}
	cases = append(cases, []byte(b.String()+"last="+strings.Repeat("1", 25)+end))
	// A small group of long Cookie values can use deferred keys. Cover
	// the slot, transition and transfer limits and interleave both views.
	b.Reset()
	b.WriteString("GET / HTTP/1.1\r\nHost: example.invalid\r\nCookie: ")
	for i, n := range []int{127, 128, 129, 255, 256, 257, 767, 768, 769,
		maxPackedRegion, maxPackedRegion + 1, maxPackedRegion + 2, 4097} {
		if i > 0 {
			b.WriteString("; ")
		}
		token := []string{"word.123", "page%20x"}[i%2]
		fmt.Fprintf(&b, "p%d=%s", i, strings.Repeat(token, n/len(token)+1)[:n])
	}
	cases = append(cases, []byte(b.String()+"\r\n\r\n"))
	shared := cfg.Ranker
	for _, ranker := range []*secvec.HTTPRegionRanker{nil, shared} {
		cfg.Ranker = ranker
		for _, k := range []int{1, 4, 17, 3} {
			cfg.Selection = ragel.RegionSelection{MinK: k, MaxK: k}
			for j, raw := range cases {
				got, err := secvec.EmbedHTTPMultiInto(raw, cfg, &lazy)
				if err != nil {
					t.Fatal(err)
				}
				if j == 0 && ranker == nil && !featureplan.Eager && (!lazy.FeatureRetention().Deferred || lazy.FeatureRetention().Slots == 0) {
					t.Fatal("did not defer numeric keys")
				}
				if j == len(cases)-1 && k == 1 && !featureplan.Eager && !lazy.FeatureRetention().Deferred {
					t.Fatal("long Cookie values were not deferred")
				}
				if i := lazy.FeatureRetention().FirstLive; i >= 0 {
					t.Fatalf("stale slot %d", i)
				}
				want, err := secvec.EmbedHTTPMultiInto(raw, cfg, &eager)
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("selection k=%d case=%d err=%v", k, j, err)
				}
				a, err := m.InspectValuesInto(raw, cfg, nil, &lazy)
				if err != nil {
					t.Fatal(err)
				}
				z, err := m.InspectValuesInto(raw, cfg, nil, &eager)
				if err != nil || !reflect.DeepEqual(a, z) {
					t.Fatalf("value k=%d case=%d err=%v", k, j, err)
				}
			}
		}
	}
}
