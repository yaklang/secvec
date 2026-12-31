package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/plans/cookie"
)

// memberIdentity projects raw spelling evidence. A proof of the value
// does not cover its key, the complete pair or a decoded spelling.
func memberIdentity(e *ragel.ListEvent, m cookieplan.Member, role ragel.ListFormEvidence, key bool) (f httpFieldMeta) {
	f.cookieRoleFlags = cookieplan.RoleFlags(role)
	if !m.Assigned {
		f.cookieFragment = true
		f.terminalCommand = cookieFragmentPlan(e) == fielddecision.OperandPresent
		return
	}
	if e.NameKnown {
		f.keyFacts = committedKey(m.KeyEnd-m.Start, e.NameClasses, e.NameForms, e.NameSketch)
		f.nameBinding, f.nameUses = f.keyFacts.binding, f.keyFacts.uses
		if key || m.Pair {
			f.cookieName = cookieplan.KeyFacts(e)
		}
	}
	f.identifier = key
	if key {
		return
	}
	if m.Pair {
		f.component = httpPair
		return
	}
	f.protocolID = e.ValueID
	f.eventCandidate = e.AssignmentDepth == 1
	f.boundEvent = e.AssignmentDepth == 2
	if e.Value.Known && e.Value.FormsKnown {
		f.wireForm = uint16(e.Value.Forms) | formChecked
		f.cookieHead = cookieLeadFacts(e.Value.Forms >> 16)
	}
	return
}
func (m *httpFieldMeta) selectMemberRole() {
	if m.cookieRoleFlags != 0 {
		m.wireForm = uint16(m.cookieRoleFlags)
		m.cookieHead = cookieLeadFacts(m.cookieRoleFlags >> 16)
	}
}
