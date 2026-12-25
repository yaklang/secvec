package secvec

import "github.com/yaklang/minirehs/ragel"

// These are whole-field grammars. Their flags do not alter the lexical
// chains, the learned vector, or the strong behavior checks.
func (m *docContextModule) catalogText(b *ragel.Builder) {
	// A parenthesized faceted filter. Every leaf must name a field and
	// supply a prefix term. There are no bare constants or function calls.
	const leaf = `-?[A-Za-z][A-Za-z0-9_]*:\^[A-Za-z0-9_]+`
	const join = ` (?:OR |AND )?`
	clause := leaf
	for depth := 0; depth < 2; depth++ {
		atom := `(?:` + leaf + `|\(` + clause + `\))`
		clause = atom + `(?:` + join + atom + `)*`
	}
	expr := clause + `\) (?:OR|AND) \(` + clause + `\)\)`
	m.spec.flags.facetFilter = literalSuffix(b, "facet_filter", "((", expr)

	f := b.Flag("numbered_titles")
	m.spec.flags.numberedTitles = f
	id := b.RegisterTrackState("numbered_titles", false, func() ragel.TrackState { return &numberedTitles{flag: f} })
	trigger := b.GuardFlagClear(f, b.GuardTrack(
		ragel.TrackMaskRaw|ragel.TrackMaskDecoded,
		b.GuardOffsetBelow(int32(maxTitlePrefix+1), b.GuardPrevInSet(cbAlphaMask, b.GuardNextInSet(cbAlphaMask, b.Lit(firstOrdinal)))),
	))
	b.OnMatch(trigger, func(c *ragel.ActionCtx) {
		ms := c.MatchStart()
		buf := c.TrackBytes()
		if ms < 5 || ms > maxTitlePrefix || len(buf) > 1024 {
			return
		}
		g := numberedTitles{flag: f}
		if !g.initPrefix(buf[:ms]) {
			return
		}
		prev := byte(' ')
		for i := c.MatchEnd(); i < len(buf); i++ {
			if !g.stepByte(buf[i], prev) {
				return
			}
			prev = buf[i]
		}
		if c.Track() == ragel.TrackRaw {
			if g.end != 0 && g.pos == g.end && g.number >= 3 {
				c.SetFlag(f)
			}
			return
		}
		c.EnterSubMachine(id)
	})
}

// Numbered titles such as "Build (Part 1) | Ship (Part 2) | Run (Part 3)".
// Require an identical unit and consecutive ordinals, starting at 1.
const (
	firstOrdinal   = " 1) | "
	maxTitleLength = 48
	maxTitleUnit   = 16
	maxTitlePrefix = maxTitleLength + len(" (") + maxTitleUnit
)

type numberedTitles struct {
	flag                     ragel.FlagID
	number, title, pos, unit int
	tail                     [maxTitleUnit + len(" 99) | ")]byte
	end                      int // position just after ')'
}

func (g *numberedTitles) Reset() { *g = numberedTitles{flag: g.flag} }

func (g *numberedTitles) initPrefix(prefix []byte) bool {
	n := len(prefix)
	if n < 5 || n > maxTitlePrefix {
		return false
	}
	space := true
	for i, x := range prefix {
		if x == '(' && i > 1 && i <= maxTitleLength+1 && space {
			unit := prefix[i+1:]
			if len(unit) < 2 || len(unit) > maxTitleUnit {
				return false
			}
			for _, v := range unit {
				if !isASCIIAlphaByte(v) {
					return false
				}
			}
			g.unit = copy(g.tail[:], unit)
			g.number = 1
			return true
		}
		if !isASCIIAlphaByte(x) && (x != ' ' || space) {
			return false
		}
		space = x == ' '
	}
	return false
}

// The literal trigger keeps ordinary words and parentheses off the
// callback path. Its lookbehind must cover the entire first caption.
func (g *numberedTitles) start(c *ragel.ActionCtx) bool {
	n := c.MatchStart() - len(firstOrdinal)
	if n < 5 || n > maxTitlePrefix {
		return false
	}
	prefix := c.Lookbehind(n + len(firstOrdinal))
	if len(prefix) != n+len(firstOrdinal) {
		return false
	}
	return g.initPrefix(prefix[:n])
}

func (g *numberedTitles) stepByte(x, prev byte) bool {
	if g.end != 0 {
		if x != g.tail[g.pos] {
			g.end = 0
			return false
		}
		g.pos++
		if g.pos == g.end+3 {
			g.title, g.end = 0, 0
		}
		return true
	}
	if x == '(' && g.title > 1 && prev == ' ' && g.number < 99 {
		g.number++
		tail := append(g.tail[:g.unit], ' ')
		if g.number >= 10 {
			tail = append(tail, '0'+byte(g.number/10))
		}
		tail = append(tail, '0'+byte(g.number%10), ')', ' ', '|', ' ')
		g.pos, g.end = 0, len(tail)-3
		return true
	}
	if g.title < maxTitleLength && isASCIIAlphaByte(x) ||
		x == ' ' && g.title > 0 && g.title <= maxTitleLength && prev != ' ' {
		g.title++
		return true
	}
	return false
}

func (g *numberedTitles) Step(c *ragel.ActionCtx, x byte) bool {
	if c.MatchStart() >= 1024 || g.number == 0 && !g.start(c) {
		g.end = 0
		return false
	}
	return g.stepByte(x, c.PrevByte())
}

func (g *numberedTitles) OnEOF(c *ragel.ActionCtx) {
	if g.end != 0 && g.pos == g.end && g.number >= 3 {
		c.SetFlag(g.flag)
	}
}
