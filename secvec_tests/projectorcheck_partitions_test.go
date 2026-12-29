package secvec_tests

import (
	"math"
	"math/rand"
	"strconv"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

// Compare all reported coordinates, including new ones added in the future.
// In particular an unavailable zero cannot replace a measured zero.
func equalProjection(t *testing.T, got, want *projector.Projection) {
	t.Helper()
	checkMeasurements(t, got)
	if got.View != want.View || got.Role != want.Role || got.RawStart != want.RawStart ||
		got.RawEnd != want.RawEnd || got.Status != want.Status || got.Complete() != want.Complete() {
		t.Fatalf("got view=%d role=%d [%d,%d) status=%v complete=%t, want view=%d role=%d [%d,%d) status=%v complete=%t",
			got.View, got.Role, got.RawStart, got.RawEnd, got.Status, got.Complete(),
			want.View, want.Role, want.RawStart, want.RawEnd, want.Status, want.Complete())
	}
	for i := range want.Vector {
		if got.Has(i) != want.Has(i) || want.Has(i) && math.Float32bits(got.Vector[i]) != math.Float32bits(want.Vector[i]) {
			t.Fatalf("view %d d[%d] = %g known=%t, want %g known=%t",
				got.View, i, got.Vector[i], got.Has(i), want.Vector[i], want.Has(i))
		}
	}
}

// Exercise the borrowed Feed buffer as well as byte boundaries. One seed
// forces byte-at-a-time delivery; the others vary chunk sizes reproducibly.
func partition(t *testing.T, s *ragel.GrammarStream, role ragel.Role, start int, text string, seed int64) ragel.FieldFacts {
	t.Helper()
	if err := s.Begin(role, start); err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(seed))
	var buf [17]byte
	for len(text) > 0 {
		n := 1
		if seed != 0 {
			n = min(len(text), 1+rng.Intn(len(buf)))
		}
		copy(buf[:n], text[:n])
		if err := s.Feed(buf[:n]); err != nil {
			t.Fatal(err)
		}
		clear(buf[:n])
		if err := s.Feed(nil); err != nil {
			t.Fatal(err)
		}
		text = text[n:]
	}
	f, err := s.End()
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestProjectPartitionInvariance(t *testing.T) {
	const role, start = 31, 1009
	for _, tc := range []struct {
		name, text string
		view       ragel.GrammarView
	}{
		{"raw", "paint(mix(blue, green))", ragel.RawView},
		{"same-spelling", "mint", ragel.PercentView},
		{"form", "blue+ink%2Bpaper", ragel.FormView},
		{"json", "caf\\u00E9 \\uD83C\\uDF31", ragel.JSONView},
		{"utf8", "薄荷与青柠", ragel.JSONView},
		{"local-recovery", "mix(blue", ragel.PercentView},
		{"long-tail", strings.Repeat("blue paper ", 23) + "draw%28box%29", ragel.PercentView},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s ragel.GrammarStream
			plan := vecplan.View(tc.view)
			end := start + len(tc.text)
			s.Reset(plan, nil)
			base := commitProjectorField(t, &s, role, start, tc.text)
			views := []ragel.GrammarView{ragel.RawView}
			if tc.view != ragel.RawView {
				views = append(views, tc.view)
			}
			for _, seed := range []int64{0, 17, 73, 1301, 20261229} {
				t.Run("seed"+strconv.FormatInt(seed, 10), func(t *testing.T) {
					s.Reset(plan, nil)
					f := partition(t, &s, role, start, tc.text, seed)
					for _, v := range views {
						want := project(t, base, v, role, start, end)
						got := project(t, f, v, role, start, end)
						equalProjection(t, &got, &want)
					}
				})
			}
		})
	}
}

func TestProjectionReuseAcrossWidths(t *testing.T) {
	// Alternate short scalar, long partial, and terminal-boundary widths
	// through one message and one destination. Each reference starts cold.
	const seed = 98531
	rng := rand.New(rand.NewSource(seed))
	plan := vecplan.View(ragel.PercentView)
	var live, fresh ragel.GrammarStream
	var dst projector.Projection
	live.Reset(plan, nil)
	start := 37
	for j, n := range []int{1, 129, 3, 65, 2, 64, 23, 63, 24, 48, 47, 1} {
		role := ragel.Role(15 + j%2)
		// Keep one encoded letter and move the fork across the field.
		at := rng.Intn(n)
		text := strings.Repeat("a", at) + "%6D" + strings.Repeat("q", n-at-1)
		partSeed := rng.Int63()
		t.Run(strconv.Itoa(j)+"-width"+strconv.Itoa(n), func(t *testing.T) {
			t.Logf("partition seed=%d fork=%d", partSeed, at)
			fresh.Reset(plan, nil)
			base := commitProjectorField(t, &fresh, role, start, text)
			f := partition(t, &live, role, start, text, partSeed)
			for _, v := range []ragel.GrammarView{ragel.RawView, ragel.PercentView} {
				reuseProjection(t, &dst, f, v, true)
				want := project(t, base, v, role, start, start+len(text))
				equalProjection(t, &dst, &want)
			}
		})
		start += len(text) + 1
	}
}
