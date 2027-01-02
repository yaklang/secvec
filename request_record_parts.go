package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// The log format permits fragments without a declared MIME boundary.
// Its raw filename marker spans the whole body, even after the last
// retained fragment. Only complete local token sets reach the part policy.
func inspectMultipartRecordBody(body []byte, chunked bool) scalarProof {
	var parts [16]ragel.RequestPart
	var r ragel.RequestPartReader
	if r.Reset(uploadPartExcerptSet.LiteralMask, 0, parts[:]) != nil || r.Feed(body, true) != nil {
		return scalarProof{}
	}
	f := r.Facts()
	if chunked && f.Lo&(1<<upExcerptFnameEq) != 0 {
		return scalarProof{ClassFileUpload, "chunked_multipart_upload"}
	}
	for _, part := range parts[:f.Count] {
		if part.Lo&(1<<upExcerptDisp|1<<upExcerptFnameEq) != 0 {
			if p := inspectPartTokens(body[part.Start:part.End], part.Lo); p.family != "" {
				return p
			}
		}
	}
	if p := serverScriptProof(body); p.family != "" {
		return p
	}
	return uploadConfigProof(body)
}

// This scalar grammar consumes at most twelve candidate lines and
// four following headers apiece. The value is a lookahead only, so it
// is still eligible as the next candidate without reading it again.
func multipartFieldScriptProof(raw []byte) scalarProof {
	if len(raw) < 40 || len(raw) > maxProofBytes || !operandStarts(raw, "--") {
		return scalarProof{}
	}
	const candidates, headers = 12, 4
	var table [candidates*(headers+1) + 1]ragel.RequestPart
	var r ragel.RequestPartReader
	if r.ResetLines(plans.PartHeaders(), uploadPartExcerptSet.LiteralMask, 0, table[:]) != nil || r.Feed(raw, true) != nil {
		return scalarProof{}
	}
	lines := table[:r.Facts().Count]
	for i := 0; i < candidates && len(lines) > 0; i++ {
		e := lines[0]
		lines = lines[1:]
		if !e.Terminated || e.Role != plans.PartDisposition || e.Lo&(1<<upExcerptFnameEq) != 0 {
			continue
		}
		for j := 0; j < headers && len(lines) > 0; j++ {
			h := lines[0]
			lines = lines[1:]
			if !h.Terminated {
				return scalarProof{}
			}
			if h.Start == h.End {
				if len(lines) == 0 || !lines[0].Terminated {
					return scalarProof{}
				}
				val := raw[lines[0].Start:lines[0].End]
				if len(val) >= 14 && sliceHasPrefixASCII(val, "javascript:") &&
					(browserScalar(val) != "" || encodedBrowserDocument(trimScalar(val[11:]), false)) {
					return scalarProof{ClassXSS, "script_destination"}
				}
				break
			}
		}
	}
	return scalarProof{}
}
