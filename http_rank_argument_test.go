//go:build minirehs_regions

package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestArgumentReductionContract(t *testing.T) {
	p := getRulesEngine().prog
	for _, engine := range []*ragel.Program{p, p.PureGoView()} {
		sc, err := engine.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		for i, tt := range []struct {
			data    string
			loc     ParamLocation
			wire    bool
			want    HTTPBehavior
			changes uint32
		}{
			{"dir%20C%3A%5Cwork", LocBody, false, HTTPBehaviorCommand, 3},
			{"dir%20C%3A%5Cwork%", LocBody, false, 0, 0},
			{"dir%20C%3A%5Cwork", LocCookie, true, 0, 0},
			{"dir%20C%3A%5Cwork", LocCookie, false, HTTPBehaviorCommand, 3},
			{"directory listing", LocCookie, false, 0, 0},
			{"dir C:\\work", LocCookie, true, HTTPBehaviorCommand, 0},
			{"dir C:\\work", LocCookie, false, 0, 0},
		} {
			m := httpFieldMeta{argument: ragel.SyntaxTokens, component: httpValueOnly, container: httpForm}
			cfg := ragel.SyntaxOptions{Languages: m.argument, Field: argumentEncoding(tt.loc, &m)}
			if err = sc.SetSyntaxReducer(cfg, reduceArgument); err != nil {
				t.Fatal(err)
			}
			data := []byte(tt.data)
			if _, err = engine.ScanStream(data, 0, ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true}, sc); err != nil {
				t.Fatal(err)
			}
			clear(data)
			role, ok := argumentContract(tt.loc, len(data), &m, &sc.Stats)
			if !ok {
				t.Fatalf("case %d missing role", i)
			}
			d := role.decide(sc.Actions(), tt.wire)
			if d.need != 0 || d.kind != tt.want || d.kind != 0 && d.changes != tt.changes {
				t.Fatalf("case %d vote %+v", i, d)
			}
			if tt.loc == LocCookie && d.basis != HTTPBasisUnknown {
				t.Fatalf("unexpected basis for %d", i)
			}
			if tt.changes != 0 {
				role.width++
				if got := role.decide(sc.Actions(), tt.wire); got.kind != 0 || got.need != 0 {
					t.Fatalf("used partial coverage in case %d", i)
				}
			}
		}
	}
}
