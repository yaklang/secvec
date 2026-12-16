package secvec

import "github.com/yaklang/minirehs/ragel"

// A dormant machine collects only exact spans of inline path
// references and HTTPS link targets. Neither text nor hostnames survive
// the scan. Independent context and chain checks run at document EOF.
const inlineLimit = 1024

type inlineProse struct {
	bounds       [2][2]uint16
	paths, links uint8
}

func (p *inlineProse) contains(a, z int32) bool {
	if int(p.paths)+int(p.links) > len(p.bounds) {
		return false
	}
	for _, b := range p.bounds {
		if int32(b[0]) <= a && z <= int32(b[1]) {
			return true
		}
	}
	return false
}

type inlineReference struct {
	doc                        ragel.SubMachineID
	start, part                int
	link, host, dotted, hyphen bool
}

func (m *docContextModule) inlineReferences(b *ragel.Builder) {
	doc := m.spec.subs.docCtx
	id := b.RegisterTrackState("inline_prose", false, func() ragel.TrackState { return &inlineReference{doc: doc} })
	// Each entry has a SIMD-filterable literal. In particular, do not
	// schedule a delimiter observer on every byte of ordinary traffic.
	b.OnMatch(b.Lit(" \x60/"), func(c *ragel.ActionCtx) {
		if c.Track() != ragel.TrackRaw || c.MatchEnd() >= inlineLimit {
			return
		}
		c.EnterSubMachine(id)
		x := c.TrackState(id).(*inlineReference)
		*x = inlineReference{doc: doc, start: c.MatchEnd() - 1}
	})
	b.OnMatch(b.Lit("](https://"), func(c *ragel.ActionCtx) {
		// At EOF also require a unique balanced pair of brackets.
		if c.Track() != ragel.TrackRaw || c.MatchEnd() >= inlineLimit || c.MatchStart() < 2 || c.PrevByte() == '[' {
			return
		}
		c.EnterSubMachine(id)
		x := c.TrackState(id).(*inlineReference)
		*x = inlineReference{doc: doc, link: true, host: true, start: c.MatchEnd()}
	})
}

func (x *inlineReference) Reset()                 { *x = inlineReference{doc: x.doc} }
func (x *inlineReference) OnEOF(*ragel.ActionCtx) {}

func (x *inlineReference) Step(c *ragel.ActionCtx, b byte) bool {
	i := c.MatchStart()
	if i >= inlineLimit || i-x.start > 192 {
		return false
	}
	letter, digit := isASCIIAlphaByte(b), jsonDigit(b)
	if x.host {
		switch {
		case letter || digit:
			x.part++
			x.hyphen = false
		case b == '-' && x.part > 0:
			x.hyphen = true
			x.part++
		case b == '.' && x.part > 0 && !x.hyphen:
			x.part, x.dotted = 0, true
		case b == '/' && x.dotted && x.part >= 2 && !x.hyphen:
			x.host, x.part, x.start = false, 0, i
		default:
			return false
		}
		return x.part <= 63
	}
	switch {
	case letter || b == '_' || digit:
		x.part++
	case x.part > 0 && (b == '-' || b == '.' || b == '/'):
		x.part = 0
	case x.link && b == ')' && (x.part > 0 || i > x.start+1 && c.PrevByte() == '/'),
		!x.link && b == 96 && x.part > 0:
		// Only a link can end in a directory separator. The preceding
		// state has already rejected empty and relative components.
		d := &c.TrackState(x.doc).(*docContextTrackState).inline
		if n := int(d.paths) + int(d.links); n < len(d.bounds) {
			d.bounds[n] = [2]uint16{uint16(x.start), uint16(i)}
		}
		if x.link {
			d.links++
		} else {
			d.paths++
		}
		return false
	default:
		return false
	}
	return true
}
