package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

// DeliveredRoute carries only results for the physical path. Offset excludes
// an absolute target's authority. No authority is a path segment.
type DeliveredRoute struct {
	Facts           ragel.PathFacts
	Projection      HTTPRouteProjection
	First           HTTPRoutePart
	Offset          int
	Complete, Plain bool
}

func (p *fieldProjection) takeRoute(o ragel.FlowOutput, out *DeliveredRoute) {
	f, off, n, ok := o.PathLayout()
	if !ok {
		return
	}
	out.Facts, out.Offset = f, off
	var admission argumentPathAdmission
	screen := p.layoutScreen
	for i := 0; i < n; i++ {
		e, have := o.PathElement(i)
		if !have {
			return
		}
		admission.observe(e)
		part, emit := out.Projection.Commit(e, f.Bytes, screen)
		if !emit {
			continue
		}
		if part.Field && out.Projection.Fields == 1 {
			out.First = part
		}
		if dst := p.endpoint; dst != nil {
			*dst = append(*dst, '/')
			if part.Replacement != "" {
				*dst = append(*dst, part.Replacement...)
			} else {
				*dst = o.AppendPathLabel(*dst, i)
			}
		}
	}
	if dst := p.endpoint; dst != nil && n == 0 {
		*dst = append(*dst, '/')
	}
	out.Complete = out.Projection.Complete(f, f.Bytes)
	out.Plain = out.Complete && admission.pathAdmitted(f, f.Bytes, 0)
}

func (r *DeliveredRoute) project(h *httpRequestEvidence) {
	if !r.Complete {
		return
	}
	h.depth, h.dynamic = r.Projection.Depth, r.Projection.Dynamic
	f := &r.Facts
	h.path.staticExt = f.Last&(1<<vecplan.PathStatic) != 0
	h.path.authLogin = f.Seen&(1<<vecplan.PathAuth) != 0
	h.path.bulkExport = f.Seen&(1<<vecplan.PathBulk) != 0
	h.path.upload = f.Seen&(1<<vecplan.PathUpload) != 0
	h.path.webhookRPC = f.Seen&(1<<vecplan.PathRPC) != 0
	h.path.admin = f.Seen&(1<<vecplan.PathAdmin) != 0
	h.path.debugProbe = f.Seen&(1<<vecplan.PathDebug) != 0
	h.path.debugMetrics = f.Seen&(1<<vecplan.PathMetrics) != 0
}

// The protocol projection always receives the route, including literal
// components. The parameter consumer ranks dynamic or unresolved roles.
// Extension and authority names alone never suppress a field.
func (p *httpProtocolFacts) targetOperand(r *FieldResult) bool {
	v := &r.Signals.Route
	if !v.Plain || v.Projection.Fields > 0 || r.Signals.Line.Status != 0 || r.Identity.Discontinuous || r.liveFacts().Status != 0 {
		return true
	}
	const independent = uint64(1<<vecplan.PathSensitiveSuffix | 1<<vecplan.PathSensitiveContains | 1<<vecplan.PathSensitiveComposite | 1<<vecplan.PathWireAnomaly | 1<<vecplan.PathPrivilege)
	return v.Facts.Seen&independent != 0
}

func (p *fieldProjection) takeLayout(o ragel.FlowOutput, r *FieldResult, f *ragel.FieldFacts) {
	if r.Identity.Part == plans.FlowTarget {
		p.takeRoute(o, &r.Signals.Route)
	} else if w := p.attachments; w != nil && r.Identity.Part == plans.FlowHeaderValue && !r.Identity.Discontinuous && r.State == FieldReady {
		if ref, prev, last, ok := o.Locator(); ok {
			w.references = append(w.references, referenceColumn{source: ref, role: r.Identity.Property.Role, start: f.RawStart, end: f.RawEnd, status: f.Status | ref.Status, scheme: uint16(ref.Scheme), last: last, before: prev})
			r.Signals.reference = uint32(len(w.references))
		}
	}
}
