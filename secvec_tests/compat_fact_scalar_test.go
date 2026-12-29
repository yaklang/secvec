package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/projector"
)

func TestFactScalarReadiness(t *testing.T) {
	p := fieldplan.ScalarRollup()
	var r ragel.RollupReader
	reject := func(stats ragel.Rollup, kind fielddecision.ScalarKind) {
		t.Helper()
		if v, ok := projector.Scalar(stats, kind, false, false); ok || v != (secvec.PVec2x{}) {
			t.Fatal("unsupported result was published")
		}
	}
	reject(r.Finish(), fielddecision.ScalarIdentifier)
	reject(ragel.Rollup{Complete: true}, fielddecision.ScalarIdentifier)
	reject(ragel.Rollup{Complete: true, Width: 65}, fielddecision.ScalarIdentifier)
	reject(ragel.Rollup{Width: 7}, fielddecision.ScalarIdentifier)
	r.Reset(p)
	for _, b := range []byte("tRuE") {
		r.Put(b)
	}
	stats := r.Finish()
	yes, one := projector.Scalar(stats, fielddecision.ScalarIdentifier, true, false)
	no, two := projector.Scalar(stats, fielddecision.ScalarIdentifier, false, false)
	if !one || !two || yes[secvec.DimNumericPurity] != .8 || no[secvec.DimNumericPurity] != 0 {
		t.Fatal("exact spelling must come from the independent fact")
	}
	yes[secvec.DimNumericPurity] = 0
	if yes != no {
		t.Fatal("boolean affected unrelated features")
	}
	reject(stats, fielddecision.ScalarTime)
	reject(stats, fielddecision.ScalarDotted)
	reject(stats, fielddecision.ScalarKind(255))
	for _, s := range []string{"", "编号", "A\x00B", "word name", strings.Repeat("a", 65), strings.Repeat("0", 300)} {
		r.Reset(p)
		for i := 0; i < len(s); i++ {
			r.Put(s[i])
		}
		if got := r.Finish(); got != (ragel.Rollup{Width: len(s)}) {
			t.Fatal("invalid or truncated view retained evidence")
		}
		reject(r.Finish(), fielddecision.ScalarIdentifier)
	}
}

func TestFactScalarNoAllocation(t *testing.T) {
	plan := fieldplan.ScalarRollup()
	const text = "Vol2Book_Aa1-9"
	var v secvec.PVec2x
	var ready bool
	n := testing.AllocsPerRun(32, func() {
		var r ragel.RollupReader
		r.Reset(plan)
		for i := 0; i < 64; i++ {
			r.Put(text[i%len(text)])
		}
		v, ready = projector.Scalar(r.Finish(), fielddecision.ScalarIdentifier, false, false)
	})
	if n != 0 || !ready || v[secvec.DimPayloadLenLog] == 0 {
		t.Fatalf("allocations %v", n)
	}
}
