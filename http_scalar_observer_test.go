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
		var input scalarColumnSubscription
		buf := []byte(row.data)
		x := captureScalarColumn(t, &input, buf, plans, false, false, false)
		if !x.column.Distribution.Complete || x.column.Distribution.Width != len(buf) {
			t.Fatal("missing column")
		}
		a := x
		wantWin := httpScalarSyntaxWindow(buf, true)
		input.release()
		clear(buf)
		eager, ok := a.project(row.kind, false)
		if !ok || eager.fit != row.fit {
			t.Errorf("spelling projection %q complete=%v fit=%v want=%v", row.data, ok, eager.fit, row.fit)
		}
		deferred, ok := a.project(row.kind, true)
		if !ok {
			t.Fatal("unavailable delayed scalar")
		}
		if deferred.keys.Width != 0 && !deferred.keys.Finish(&deferred.value, nil) {
			t.Fatal("cannot finish scalar")
		}
		if deferred.value != eager.value || deferred.window != eager.window || deferred.decimal != eager.decimal || deferred.fit != eager.fit || deferred.shape != eager.shape {
			t.Fatal("observer changed after release")
		}
		atom := classifyTerminal(a.column.Terminal())
		win := eager.window
		if !atom.admitted && win != wantWin {
			t.Fatal("window from other spelling", win, wantWin)
		}
	}
}
