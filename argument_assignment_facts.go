package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

var argumentAssignments = func() *ragel.FormPlan {
	f, err := vecplan.ArgumentAssignments(screenAssignmentFields)
	if err != nil {
		panic(err)
	}
	return f
}()

// The outer wire and its canonical component have separate masks. In
// particular a pending percent prefix may be completed by trailing padding.
type argumentCollection struct {
	record                                      assignmentRecord
	size                                        int
	roleConflict, additionalConflict, committed bool
}

// Observe one physically committed pair. Only its detached dispatch,
// assignment and edge counters participate in the collection reduction.
func (c *argumentCollection) observe(pair ragel.FormPair, edges ragel.AssignmentEdges, a ragel.Assignment, details ragel.FormDetails, width int) {
	r := &c.record
	r.wireTags |= edges.Tags
	r.wireTokens |= uint16(edges.EndTokens)
	r.leading += edges.Leading
	r.trailingBytes += edges.Trailing
	pair.Start += edges.Leading
	pair.End -= edges.Trailing
	if pair.Start == pair.End && edges.Trailing > 0 {
		return
	}
	if details.ValueKnown && details.ValueForms&1 != 0 {
		c.roleConflict = true
		c.additionalConflict = c.additionalConflict || a.KeyClass&assignmentRole != 0
	}
	r.observe(&pair, a, width-edges.Trailing)
}

func (c *argumentCollection) finish(kind ragel.FlowKind, width int) {
	c.size = width - c.record.leading - c.record.trailingBytes
	c.committed = (kind == plans.FlowQuery || kind == plans.FlowForm) && c.size >= 0
}

func (c *argumentCollection) assignmentFacts() (flags uint64, proof scalarProof, overlong, known bool) {
	r := &c.record
	flags = uint64(r.tags | r.tokens | r.wireTags | r.wireTokens)
	known = c.committed
	if !known || c.size < 5 {
		return
	}
	overlong = r.tokens&(1<<hppOverlong) != 0
	if overlong || c.size > maxProofBytes || r.invalid || r.overflow || r.tags&(1<<hppBreak|1<<hppSemi) != 0 {
		return
	}
	if c.roleConflict && (r.n == 1 && !r.trailing || c.additionalConflict && !r.trailing) {
		proof = scalarProof{ClassHPP, "hpp_comma_role"}
	}
	return
}

// A conservative screening condition. Fingerprint collisions only request
// the additional structured proof; they do not establish identity.
func (c *argumentCollection) queryProofRequired(multi bool) bool {
	r := &c.record
	wire := r.wireTags | r.tags
	if !c.committed || wire&(1<<hppSemi|assignmentLine) != 0 {
		return true
	}
	if wire&assignmentPercent != 0 {
		return multi || wire&(1<<hppComma|1<<hppAmp) != 0 || (r.tokens|r.wireTokens)&assignmentPrefix != 0
	}
	return (multi || wire&(1<<hppComma) != 0) && !r.plain(0)
}

func (c *argumentCollection) assignmentWireEvidence() (alert, fallback httpWireAlertKind, known bool) {
	_, proof, noncanonical, ok := c.assignmentFacts()
	if proof.family == ClassHPP {
		alert = wireAlertHPP
	}
	if noncanonical {
		fallback = wireAlertSmuggling
	}
	return alert, fallback, ok
}
