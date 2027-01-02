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

func (m *docContextModule) inlineReferences(b *ragel.Builder) {
	doc := m.spec.subs.docCtx
	// Each entry has a SIMD-filterable literal with tight C99 track, offset,
	// and neighbor guards. TrackRaw buffers are complete, so validate spans
	// synchronously without waking a per-byte Go sub-machine.
	b.OnMatch(b.GuardTrack(ragel.TrackMaskRaw, b.GuardOffsetBelow(inlineLimit-3, b.GuardNextInSet(cbWordMask, b.Lit(" \x60/")))), func(c *ragel.ActionCtx) {
		scanInlineReference(c, doc, c.MatchEnd()-1, false)
	})
	b.OnMatch(b.GuardTrack(ragel.TrackMaskRaw, b.GuardOffsetBelow(inlineLimit-10, b.GuardPrevNot('[', b.GuardNextInSet(cbAlnumMask, b.Lit("](https://"))))), func(c *ragel.ActionCtx) {
		// At EOF also require a unique balanced pair of brackets.
		if c.MatchStart() < 2 {
			return
		}
		scanInlineReference(c, doc, c.MatchEnd(), true)
	})
}

func scanInlineReference(c *ragel.ActionCtx, doc ragel.SubMachineID, start int, link bool) {
	base := c.MatchEnd()
	rem := inlineLimit - base
	if rem <= 0 {
		return
	}
	la := c.Lookahead(min(385, rem))
	host := link
	part := 0
	dotted, hyphen := false, false
	for k, ch := range la {
		i := base + k
		if i-start > 192 {
			return
		}
		letter, digit := isASCIIAlphaByte(ch), jsonDigit(ch)
		if host {
			switch {
			case letter || digit:
				part++
				hyphen = false
			case ch == '-' && part > 0:
				hyphen = true
				part++
			case ch == '.' && part > 0 && !hyphen:
				part, dotted = 0, true
			case ch == '/' && dotted && part >= 2 && !hyphen:
				host, part, start = false, 0, i
			default:
				return
			}
			if part > 63 {
				return
			}
			continue
		}
		switch {
		case letter || ch == '_' || digit:
			part++
		case part > 0 && (ch == '-' || ch == '.' || ch == '/'):
			part = 0
		case link && ch == ')' && (part > 0 || i > start+1 && k > 0 && la[k-1] == '/'),
			!link && ch == 96 && part > 0:
			// Only a link can end in a directory separator. The preceding
			// state has already rejected empty and relative components.
			d := &c.TrackState(doc).(*docContextTrackState).inline
			if n := int(d.paths) + int(d.links); n < len(d.bounds) {
				d.bounds[n] = [2]uint16{uint16(start), uint16(i)}
			}
			if link {
				d.links++
			} else {
				d.paths++
			}
			return
		default:
			return
		}
	}
}
