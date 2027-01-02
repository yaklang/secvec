//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"math"
	"slices"
	"testing"

	sv "github.com/yaklang/secvec"
)

func TestHTTPReviewFactsLifetime(t *testing.T) {
	f, cfg, w := screenWorker(t)
	var original sv.HTTPRegionWorkspace
	defer original.Close()
	var empty sv.HTTPReviewFacts
	canary := sv.HTTPReviewCandidate{Field: 7, MayPass: true, Vector: sv.HTTPReviewVector{.25}}
	unchanged := canary
	if _, ok := empty.Index(); ok || empty.ProjectInto(&canary) || canary != unchanged {
		t.Fatal("absent observations modified a candidate")
	}
	if _, _, _, err := f.ReviewFactsInto(nil, cfg, nil, nil); err == nil {
		t.Fatal("missing workspace accepted")
	}
	seen := 0
	for i, makeReq := range []func() []byte{
		verifiedReviewRequest,
		func() []byte {
			return []byte("GET /shop HTTP/1.1\r\nHost: shop.example\r\nCookie: theme=onload=done; metric=onerror=failed\r\n\r\n")
		},
		func() []byte { return []byte("GET /shop?next=blue&next=red HTTP/1.1\r\nHost: shop.example\r\n\r\n") },
		func() []byte {
			return []byte("GET /shop HTTP/1.1\r\nHost: shop.example\r\nCookie: theme=light\r\n\r\n")
		},
		verifiedReviewRequest,
	} {
		msg := slices.Clone(makeReq())
		before, want, err := f.ReviewCandidatesInto(msg, cfg, nil, &original)
		if err != nil {
			t.Fatal(err)
		}
		r, c, borrowed, err := f.ReviewFactsInto(msg, cfg, nil, w)
		if err != nil {
			t.Fatal(i, err)
		}
		if r.Alert != before.Alert || r.Review != before.Review || r.Incomplete != before.Incomplete || len(c) != len(want) || len(borrowed) != len(want) {
			t.Fatal(i, "changed candidate set")
		}
		snapshots := slices.Clone(borrowed)
		clear(msg)
		clear(c)
		clear(r.Regions.Fields)
		_, _, _, err = f.ReviewFactsInto([]byte("GET / HTTP/1.1\r\n\r\n"), cfg, nil, w)
		if err != nil {
			t.Fatal(err)
		}
		for j := len(want) - 1; j >= 0; j-- {
			v := want[j]
			src := &snapshots[j]
			k, ok := src.Index()
			if !ok || k != before.Regions.Fields[v.Field].Index {
				t.Fatal(i, j, "slot ownership")
			}
			var out sv.HTTPReviewCandidate
			if src.ProjectInto(nil) || !src.ProjectInto(&out) || out.MayPass != v.MayPass || out.MayAlert != v.MayAlert || out.Field != v.Field {
				t.Fatal(i, j, "permission or rank changed")
			}
			for n, b := range v.Vector {
				if math.Float32bits(b) != math.Float32bits(out.Vector[n]) {
					t.Fatal(i, j, n, "coordinate changed")
				}
			}
			if n := testing.AllocsPerRun(100, func() {
				if !src.ProjectInto(&out) {
					panic("missing")
				}
			}); n != 0 {
				t.Fatal("project allocations", n)
			}
			seen++
		}
	}
	if seen < 2 {
		t.Fatal("missing positive observations")
	}
}
