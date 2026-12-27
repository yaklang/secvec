//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/secvec/internal/fieldplan"
	"strings"
	"testing"
)

func TestScalarObserverWithoutSource(t *testing.T) {
	plans := fieldplan.HTTPScalars()
	plans.Column = plans.Windows
	for _, row := range []struct {
		data string
		kind scalarKind
		fit  float32
	}{
		{"Oak", cleanIdent, 1}, {"A1234", cleanIdent, .32}, {"1976-08-04T22:00:00Z", cleanTimestamp, .9},
		{strings.Repeat("alpha.", 18) + "test", cleanDotTilde, .24}, {"1234", cleanNumber, 1},
	} {
		var input scalarSpelling
		buf := []byte(row.data)
		x := input.project(buf, plans, false, false, false)
		if !x.column.complete() {
			t.Fatal("missing column")
		}
		a := scalarAdmission{kind: row.kind, strict: true, column: x.column}
		wantWin := httpScalarSyntaxWindow(buf, true)
		input.reset()
		clear(buf)
		shape, fit := a.sparseShape()
		if fit != row.fit {
			t.Fatal("spelling projection", fit)
		}
		var eager, deferred PVec2x
		var p pendingSpectrum
		atom := a.column.terminal()
		win, decimal := projectScalarObserver(len(buf), shape, fit, false, true, atom, &a, nil, &eager, nil)
		win2, decimal2 := projectScalarObserver(len(buf), shape, fit, false, true, atom, &a, nil, &deferred, &p)
		if p.n != 0 {
			p.finishScalar(deferred[:])
		}
		if deferred != eager || win2 != win || decimal != decimal2 {
			t.Fatal("observer changed after release")
		}
		if !atom.sparseAdmitted() && win != wantWin {
			t.Fatal("window from other spelling", win, wantWin)
		}
	}
}
