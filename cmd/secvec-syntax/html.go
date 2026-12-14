package main

import "github.com/yaklang/minirehs/ragel"

var htmlKinds = [...]string{
	ragel.HTMLAttributeOther: "other", ragel.HTMLAttributeHandler: "handler", ragel.HTMLAttributeStyle: "style",
	ragel.HTMLAttributeResource: "resource", ragel.HTMLAttributeType: "type", ragel.HTMLAttributeScriptURI: "script_uri",
}

type htmlProjection struct {
	Seen  uint16                    `json:"seen"`
	Count uint16                    `json:"count"`
	Spans []ragel.HTMLAttributeSpan `json:"spans"`
	// An unmappable owner yields null. Empty values and missing calls
	// have no source bytes and use a zero pair.
	Raw []*[8]uint32 `json:"raw_ranges,omitempty"`
}

func projectHTML(x *ragel.HTMLAttributeSet, source func(uint32, uint32) (uint32, uint32, bool)) *htmlProjection {
	if x == nil {
		return nil
	}
	p := &htmlProjection{Seen: x.Seen, Count: x.Count, Spans: x.Spans[:min(x.Count, ragel.MaxHTMLAttributes)]}
	if source == nil {
		return p
	}
	p.Raw = make([]*[8]uint32, len(p.Spans))
	for i, a := range p.Spans {
		var raw [8]uint32
		ok := true
		for j, part := range [4][2]uint32{{a.TagFrom, a.TagTo}, {a.NameFrom, a.NameTo}, {a.From, a.To}, {a.FirstCall.From, a.FirstCall.To}} {
			if part[0] == part[1] {
				continue
			}
			raw[2*j], raw[2*j+1], ok = source(part[0], part[1])
			if !ok {
				break
			}
		}
		if ok {
			p.Raw[i] = &raw
		}
	}
	return p
}

func projectFieldHTML(a *ragel.HTMLAttributeSet, f *ragel.FieldSyntax) *htmlProjection {
	if f == nil {
		return nil
	}
	return projectHTML(a, f.RawRange)
}

func projectTrackHTML(sc *ragel.Scratch, tr ragel.TrackKind) *htmlProjection {
	return projectHTML(sc.HTMLAttributes(tr), func(i, j uint32) (uint32, uint32, bool) {
		a, b, ok := sc.TrackRawRange(tr, int(i), int(j))
		return uint32(a), uint32(b), ok
	})
}
