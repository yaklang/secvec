//go:build minirehs_regions

package secvec_tests

import (
	"math"

	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestPendingScalarSpectrum(t *testing.T) {
	for _, sample := range []struct {
		s string
		k scalarKind
	}{{"1", cleanNumber}, {"-1", cleanNumber}, {"2234411", cleanNumber},
		{"blue12", cleanIdent}, {"blue_Grass-9", cleanIdent}, {strings.Repeat("f390AA3c", 8), cleanHex}} {
		var want, got secvec.PVec2x
		var deferred secvec.ProjectionKeys
		projectScalar([]byte(sample.s), sample.k, &want)
		projectScalarCandidate([]byte(sample.s), sample.k, &got, &deferred)
		if len(sample.s) > 1 && (deferred.Width == 0 || got == want) {
			t.Fatal("expected deferred transition spectrum", sample.s)
		}
		if deferred.Width != 0 {
			deferred.Finish(&got, nil)
		}
		for i, x := range want {
			if math.Float32bits(x) != math.Float32bits(got[i]) {
				t.Fatalf("%q dim %d got %v want %v", sample.s, i, got[i], x)
			}
		}
	}
}

func TestShortDecimalCompleteDomain(t *testing.T) {
	var global, wantGlobal secvec.HTTPGlobalVector
	for _, raw := range []string{"", "-", "-1", "+1", "1e3", "0.01", "12345", " 12", "1\x00", "1\xff"} {
		var v secvec.PVec2x
		if projectDecimal([]byte(raw), &v) || v != (secvec.PVec2x{}) {
			t.Fatalf("admitted %q", raw)
		}
	}
	var digits [4]byte
	for width, limit := 1, 10; width <= 4; width, limit = width+1, limit*10 {
		for value := range limit {
			q := value
			for i := width - 1; i >= 0; i-- {
				digits[i] = '0' + byte(q%10)
				q /= 10
			}
			raw := digits[:width]
			var got, want secvec.PVec2x
			if !projectDecimal(raw, &got) {
				t.Fatalf("rejected %q", raw)
			}
			projectScalar(raw, cleanNumber, &want)
			for i := range got {
				if math.Float32bits(got[i]) != math.Float32bits(want[i]) {
					t.Fatalf("changed %q feature %d", raw, i)
				}
			}
			global.ObserveDecimal(&got)
			(*secvec.HTTPPeakSelection)(nil).Observe(&wantGlobal, &want, secvec.LocQuery, 0, 0, ragel.SyntaxWindow{})
			if global != wantGlobal {
				t.Fatalf("changed running sums for %q", raw)
			}
		}
	}
}

// A dotted word followed by a nested escape and a backslash switches
// from morphology to full projection. Reusing the previous field's
// sparse feature assumptions can silently change the rank of i.
func TestHTTPFieldRankReuse(t *testing.T) {
	_, cfg := multiDefaults(t)
	cfg.Selection = ragel.RegionSelection{MinK: 8, MaxK: 8}
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	for _, query := range []string{
		`f=chapter.title&g=alphabet[[chapters\indexwords&h=page.next&i=alphabet%252541index\words`,
		"a=book.rev&b=plain&c=12&d=report.2020",
	} {
		raw := []byte("GET /?" + query + " HTTP/1.1\r\nHost: example.test\r\n\r\n")
		res, err := secvec.EmbedHTTPMultiInto(raw, cfg, &w)
		if err != nil {
			t.Fatal(err)
		}
		seen := 0
		for _, f := range res.Regions.Fields {
			if f.Identifier || f.Location != secvec.LocQuery {
				continue
			}
			v := (*secvec.PVec2x)(&f.Vector)
			evidence := v.HTTPRankEvidence()
			p := float32(rankSigmoid(rankRead(t, cfg.Ranker, v[:88], false).Margin))
			want := p*p + .125*evidence
			seen++
			if math.Float32bits(f.Rank) != math.Float32bits(want) {
				t.Fatalf("field %q rank %g want %g (evidence %g)", f.Name, f.Rank, want, evidence)
			}
		}
		if seen != 4 {
			t.Fatalf("ranked %d query values, want 4", seen)
		}
	}
}
