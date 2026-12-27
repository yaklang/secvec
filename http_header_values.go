package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/httpplan"
)

func (b *httpParamBatch) projectedHeaderName(id uint16, lower []byte) string {
	if id != 0 {
		return httpplan.RequestHeaderPlan().Name(id)
	}
	return b.headerName(lower)
}

func headerParameterValue(f *ragel.HeaderLine, val []byte) bool {
	switch f.Role {
	case httpplan.HeaderAccept:
		return f.ValueTags&httpplan.MarkParameter != 0 && !isAcceptNegotiation(val)
	case httpplan.HeaderParameter, httpplan.HeaderConnection, httpplan.HeaderTE:
		return f.ValueTags&httpplan.MarkParameter != 0
	}
	return true
}
