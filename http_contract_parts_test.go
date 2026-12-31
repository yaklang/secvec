package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// Record committed MIME facts under the enclosing view and part identity.
// No delimiter, transfer name or folded line is parsed by this sink.
func collectPartFacts(raw, ct []byte, b *httpParamBatch, limit int) (int, bool) {
	params := plans.ParseMIMEParams(ct)
	var reader ragel.MultipartReader
	if reader.Reset(plans.MultipartBody(true, true), 0, params.Boundary, params.AltBoundary) != nil {
		return 0, false
	}
	type attributes struct {
		name, filename string
		encoded        bool
	}
	var attrs, tentative [2]attributes
	var pending [2]bool
	var parts [2][]httpParamRef
	broken := params.Malformed || len(params.AltBoundary) != 0
	sink := ragel.MultipartSink{
		Parameter: func(e ragel.MultipartParameter) {
			v := e.Unfolded
			if v == nil {
				v = raw[e.ValueStart:e.ValueEnd]
			}
			a := &attrs[e.View]
			if e.Status&ragel.Pending != 0 {
				if !pending[e.View] {
					tentative[e.View] = *a
					pending[e.View] = true
				}
				a = &tentative[e.View]
			}
			switch e.Role {
			case plans.MIMEName:
				a.name = string(v)
			case plans.MIMEFilename:
				a.filename = string(v)
			}
		},
		Header: func(e ragel.MultipartHeader) {
			if e.Status&ragel.Pending != 0 {
				return
			}
			if e.Folded || e.Status != 0 {
				broken = true
			}
			if e.Role == plans.PartTransfer {
				attrs[e.View].encoded = e.Token == plans.PartBase64
			}
		},
		Part: func(e ragel.MultipartPart) {
			a := attrs[e.View]
			if pending[e.View] && e.AcceptPending {
				a = tentative[e.View]
			}
			pending[e.View] = false
			attrs[e.View] = attributes{}
			broken = broken || e.RecoveredSeparator || e.Status != 0
			if !e.HasBody {
				return
			}
			if a.filename != "" {
				parts[e.View] = append(parts[e.View], httpParamRef{LocBody, a.name + "@filename", a.filename})
			}
			v := raw[e.BodyStart:e.End]
			if a.encoded {
				dst := b.allocScratch(min(len(v), b.regions.decodeBytes))
				f := ragel.StandardBase64(v, dst)
				if f.Status != 0 {
					broken = true
				} else {
					v = dst[:f.Written]
					b.stats.MediaBytes += f.Written
				}
			}
			parts[e.View] = append(parts[e.View], httpParamRef{LocBody, a.name, string(v)})
		},
	}
	if reader.Feed(raw, true, sink) != nil {
		return 0, false
	}
	for _, view := range parts {
		for _, p := range view {
			if len(b.slots) >= limit {
				b.stats.mark(HTTPFieldLimit)
				return len(b.slots), true
			}
			b.addBytes(p.loc, p.name, p.value, []byte(p.value))
		}
	}
	if broken || reader.Facts().Status != 0 {
		b.stats.mark(HTTPMultipartFraming)
	}
	return len(b.slots), reader.Facts().Opened
}
