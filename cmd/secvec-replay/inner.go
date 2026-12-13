//go:build minirehs_regions

package main

import "github.com/yaklang/secvec"

type innerSyntax struct {
	ExcludedBase64 bool                  `json:"excluded_base64,omitempty"`
	Primary        secvec.StructureTrack `json:"primary"`
	Limited        bool                  `json:"limited"`
	Languages      [4]uint8              `json:"languages"`
	Alternatives   [4]uint8              `json:"alternatives"`
	Status         [4]uint16             `json:"status"`
	Observed       [4]bool               `json:"observed"`
	Regions        [4]uint16             `json:"regions"`
	Matched        [4]uint16             `json:"matched"`
	Partial        [4]uint16             `json:"partial"`
	Unsupported    [4]uint16             `json:"unsupported"`
	Anchors        []innerAnchor         `json:"anchors,omitempty"`
}

type innerAnchor struct {
	Kind      uint8      `json:"kind"`
	Languages uint8      `json:"languages"`
	Status    uint16     `json:"status"`
	Escapes   uint16     `json:"escapes"`
	Depth     uint8      `json:"depth"`
	Span      [2]uint32  `json:"span"`
	Raw       *[2]uint32 `json:"raw,omitempty"`
}

func describeInner(p *secvec.InnerProjection, evidence bool) *innerSyntax {
	if !p.Tracks[secvec.StructureRaw].Present {
		return nil
	}
	o := &innerSyntax{Primary: p.Primary, Limited: p.Limited()}
	o.ExcludedBase64 = p.Tracks[secvec.StructureBase64].Excluded
	for i, t := range p.Tracks {
		o.Languages[i], o.Alternatives[i] = uint8(t.Languages), uint8(t.Alternatives)
		o.Observed[i], o.Status[i] = t.Present, uint16(t.Status)
		o.Regions[i], o.Matched[i] = t.Regions, t.Matched
		o.Partial[i], o.Unsupported[i] = t.Partial, t.Unsupported
	}
	if evidence && p.Retained > 0 {
		o.Anchors = make([]innerAnchor, p.Retained)
		for i, x := range p.Evidence[:p.Retained] {
			e := x.Span
			a := &o.Anchors[i]
			*a = innerAnchor{Kind: uint8(e.Kind), Languages: uint8(e.Languages), Status: uint16(e.Status), Escapes: e.Escapes, Depth: e.Depth, Span: [2]uint32{e.From, e.To}}
			if x.RawFrom < x.RawTo {
				a.Raw = &[2]uint32{x.RawFrom, x.RawTo}
			}
		}
	}
	return o
}
