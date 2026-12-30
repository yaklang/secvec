package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

var pageSchemes = fieldplan.CompileWireForms("http://", "https://")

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

func (v *httpParamViews) headerReference(m *httpFieldMeta) *referenceColumn {
	i := m.headerRef
	if i == 0 || int(i) > len(v.references) || m.unfolded || m.truncated {
		return nil
	}
	return &v.references[i-1]
}
