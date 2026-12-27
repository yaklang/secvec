package secvec

import "github.com/yaklang/minirehs/ragel"

func (b *httpParamBatch) projectedHeaderName(id uint16, lower []byte) string {
	if id != 0 {
		return requestHeaderPlan.Name(id)
	}
	return b.headerName(lower)
}

func headerParameterValue(f *ragel.HeaderLine, val []byte) bool {
	switch f.Role {
	case hdrAccept:
		return f.ValueTags&markParameter != 0 && !isAcceptNegotiation(val)
	case hdrParameter, hdrConnection, hdrTE:
		return f.ValueTags&markParameter != 0
	}
	return true
}
