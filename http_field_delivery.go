package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/plans/cookie"
)

var (
	pathBinding    = independentKey("_uri_path")
	bodyBinding    = independentKey("_body")
	unnamedBinding = independentKey("")
)

// The report and the detector use the same occurrence metadata. Ordinal
// links pair a physical name and value; they are not a grouping key.
// Identically named fields are grouped only inside one container scope.
func (r *FieldResult) parameterMeta(container uint8, identifier bool) (m httpFieldMeta) {
	f, id := &r.Facts, r.Identity
	if r.HasItem && (id.Part == plans.FlowCookieValue || id.Part == plans.FlowCookieName) {
		e := &r.Item
		desc := cookieplan.Describe(e)
		// This occurrence always contributes its own column. Whole-pair
		// statistics cannot be attributed to one side of the assignment.
		desc.Pair = id.Joined
		role := r.MemberForms
		if identifier {
			role = r.KeyForms
		}
		m = memberIdentity(e, desc, role, identifier)
		m.jointBinding = e.NameMatch && e.Equal > e.Start && !identifier
	}
	m.rawWidth, m.valueWidth = f.Raw.Bytes, f.Raw.Bytes
	m.truncated = f.Status&(ragel.Pending|ragel.Partial|ragel.Overflow|ragel.Truncated) != 0
	m.identifier, m.container = identifier, container
	if identifier {
		m.component = httpNameOnly
	}
	k := r.Signals.Key
	if k.Spelling.Present && k.End >= k.Start {
		m.keyFacts = committedKey(k.End-k.Start, k.Spelling.Classes, k.Spelling.Forms, k.Spelling.Hash)
	}
	switch id.Part {
	case plans.FlowPartData:
		m.component = httpValueOnly
		m.scope = id.Scope.ID
		m.filename, m.fileContent = r.Role == plans.PartFilename || r.Role == plans.PartExtendedName, r.Role == plans.PartFileData
		if m.filename {
			m.partShape = modelPartName
		}
		if m.fileContent {
			m.partShape = modelPartContent
		}
	case plans.FlowHeaderValue:
		m.reqHeaderID = id.Property.ID
		m.headerRef = r.Signals.reference
		if m.reqHeaderID != 0 && int(m.reqHeaderID) < len(staticReqHeaderBinding) {
			m.keyFacts = staticReqHeaderBinding[m.reqHeaderID]
		}
	case plans.FlowTarget:
		m.keyFacts = pathBinding
	case plans.FlowOpaque, plans.FlowBody:
		m.keyFacts = bodyBinding
	case plans.FlowFormName, plans.FlowFormValue:
		m.formPlus = f.Raw.ContainsByte('+')
	case plans.FlowJSONName, plans.FlowJSONString, plans.FlowJSONLiteral:
		m.depth = int(id.Scope.Depth)
		m.scope = id.Scope.ID
		// Array members inherit the key's spelling, but are not repeated
		// occurrences of the same object member. Object scopes are positive.
		if id.Scope.Tag == plans.JSONArrayScope {
			m.scope = -1 - id.Ordinal
		}
		m.parent = uint64(id.Scope.ID)
		m.literal = id.Part == plans.FlowJSONLiteral
	}
	if m.keyFacts.binding == 0 {
		m.keyFacts = unnamedBinding
	}
	m.nameBinding, m.nameUses = m.keyFacts.binding, m.keyFacts.uses
	return
}

// The execution record and the parameter view are independent projections
// of a single delivery. Even a field below the selection cut contributes.
type fieldProvenance struct {
	width    int
	tracks   bool
	relation ragel.ViewRelation
	activity ragel.RegionActivity
}

func (f *fieldProvenance) attach(m *httpFieldMeta) {
	if f.tracks {
		m.capture(f.relation)
	}
}

// observe is a view of an already committed action lane. It never
// materializes the value, schedules a decoder or opens another cursor.
func (p *fieldProvenance) observe(o ragel.FlowOutput, complete bool) {
	*p = fieldProvenance{}
	if !complete {
		return
	}
	a, ok := o.Actions()
	if plans.InspectSpelling(o.Identity().Part) && o.ActionView() != ragel.RawView {
		a, ok = o.OriginalActions()
	}
	if !ok {
		return
	}
	p.relation, p.tracks = a.Relation()
	p.activity = a.Activity()
	p.width = p.relation.Raw.Width
}

// The key still owns its actions, span and group. A short ordinary
// parameter name is metadata for its linked value. A bare key, a different
// decoded spelling or an active grammar cannot be discharged as metadata.
func (r *FieldResult) identityOnly() bool {
	f := &r.Facts
	if r.Identity.Bare || r.Identity.Discontinuous || r.State != FieldReady && r.State != FieldConstant ||
		f.Status != 0 || f.Raw.Status != 0 || f.Raw.Bytes == 0 || f.Raw.Bytes > 64 ||
		f.Raw.Groups != 0 || f.Raw.Islands != 0 || !r.Shared && f.Derived.View != ragel.RawView {
		return false
	}
	const letters uint64 = ((1<<26)-1)<<1 | ((1<<26)-1)<<33 | 1<<('_'-64)
	const digits uint64 = ((1 << 10) - 1) << '0'
	m := f.Raw.Mask
	if m[0]&^digits != 0 || m[1]&^letters != 0 || m[1]&letters == 0 || m[2]|m[3] != 0 {
		return false
	}
	return true
}
