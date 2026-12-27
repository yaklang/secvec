package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/internal/httpplan"
)

var pageSchemes = fieldplan.CompileWireForms("http://", "https://")

var requestColumns = func() *ragel.HeaderColumnPlan {
	p, err := httpplan.Request().CompileHeaderColumns(
		ragel.HeaderSelection{Role: httpplan.HeaderReferer, Reference: destinationSyntax, Prefix: pageSchemes},
		ragel.HeaderSelection{Role: httpplan.HeaderOrigin, Reference: destinationSyntax, Prefix: pageSchemes},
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

func (b *httpParamBatch) retainHeader(x *ragel.HeaderColumns, role ragel.Role, n int) uint32 {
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
