package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans"
)

var pageSchemes = fieldplan.CompileWireForms("http://", "https://")

// The unranked dissection path subscribes only to the media-range form.
var requestMediaColumns = func() *ragel.PropertyColumnPlan {
	p, err := plans.RequestHead().CompileColumns(plans.AcceptColumn())
	if err != nil {
		panic(err)
	}
	return p
}()

var requestColumns = func() *ragel.PropertyColumnPlan {
	p, err := plans.RequestHead().CompileColumns(
		plans.AcceptColumn(),
		ragel.PropertySelection{Split: '?', Role: plans.HeaderReferer, Reference: destinationSyntax, Prefix: pageSchemes},
		ragel.PropertySelection{Split: '?', Role: plans.HeaderOrigin, Reference: destinationSyntax, Prefix: pageSchemes},
	)
	if err != nil {
		panic(err)
	}
	return p
}()

// Only admitted reference roles keep this result beyond the next header.
// Relative URI positions stay relative to their value. The field range
// stays in the request space, independent of deferred slot insertion.
type referenceColumn struct {
	source       ragel.ReferenceFacts
	role         ragel.Role
	start, end   int
	status       ragel.GrammarStatus
	scheme       uint16
	last, before byte
}

func (b *httpParamBatch) retainHeader(x *ragel.PropertyColumns, role ragel.Role, n int) uint32 {
	if b.views == nil || b.regions == nil || n == 0 || b.regions.maxFields > 0 && len(b.views.references) >= b.regions.maxFields {
		return 0
	}
	h, ok := x.Result()
	if !ok || h.Role != role || h.End-h.Start != n || !h.Reference.Present() {
		return 0
	}
	refs := b.views.references
	if len(refs) < cap(refs) {
		refs = refs[:len(refs)+1]
	} else {
		refs = append(refs, referenceColumn{})
	}
	p := &refs[len(refs)-1]
	p.role, p.start, p.end, p.status = role, h.Start, h.End, h.Status
	p.scheme, p.last, p.before = uint16(h.Prefix), h.Last, h.BeforeQuery
	h.Reference.Read(&p.source)
	b.views.references = refs
	return uint32(len(refs))
}

func (v *httpParamViews) headerReference(m *httpFieldMeta) *referenceColumn {
	i := m.headerRef
	if i == 0 || int(i) > len(v.references) || m.unfolded || m.truncated {
		return nil
	}
	return &v.references[i-1]
}

func (b *httpParamBatch) projectedHeaderName(id uint16, lower []byte) string {
	if id != 0 {
		return plans.RequestHeaderPlan().Name(id)
	}
	return b.headerName(lower)
}
