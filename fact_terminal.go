package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/projector"
)

// A terminal is a single committed spelling. Admission, projection and
// delayed ranking operate on this value and never on the source bytes.
type terminal struct {
	stats    ragel.Rollup
	forms    uint64
	kind     scalarKind
	admitted bool
}

func classifyTerminal(f ragel.TerminalFacts) terminal {
	t := terminal{stats: f.Rollup, forms: f.Forms}
	if !f.Rollup.Complete || f.StatisticsOnly {
		return t
	}
	t.kind, t.admitted = scalarClass(ragel.ViewFacts{Bytes: f.Rollup.Width}, f.Forms, f.Word)
	return t
}

func (t *terminal) project(delay bool) PVec2x {
	if !t.admitted {
		return PVec2x{}
	}
	v, _ := projector.Scalar(t.stats, t.kind, t.forms&fieldplan.ScalarBoolean != 0, delay)
	return v
}

func (t *terminal) decimal() bool {
	return t.admitted && t.kind == cleanNumber && t.forms&fieldplan.ScalarUnsigned != 0
}

// JSON literal admission is a property of the containing production.
// It must not loosen identifier admission in other field roles.
func (t *terminal) literal() {
	if t.stats.Complete && t.forms&fieldplan.ScalarJSONLiteral != 0 {
		t.kind, t.admitted = cleanIdent, true
	}
}

func (t *terminal) sparseAdmitted() bool {
	return t.admitted && (t.kind != cleanHex || t.forms&fieldplan.ScalarSerialHeader == 0)
}
