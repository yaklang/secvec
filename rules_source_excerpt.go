package secvec

import "github.com/yaklang/minirehs/ragel"

// Source excerpts in documentation can resolve relative paths. Recognize
// a complete *reference* including line coordinates in a comment. A bare
// path, an actual include expression, a second comment or a trailing token
// cannot complete this grammar. This flag is only used by DetectPayload.
func (m *docContextModule) sourceExcerpts(b *ragel.Builder) {
	flag := b.Flag("source_excerpt")
	m.spec.flags.sourceExcerpt = flag
	id := b.RegisterTrackState("source_excerpt", false, func() ragel.TrackState { return &sourceExcerpt{flag: flag} })
	for _, pair := range [...][2]string{{"/* ", "*/"}, {"{* ", "*}"}, {"<!-- ", "-->"}} {
		closing := pair[1]
		b.OnPrefix(ragel.PrefixTrimSOI, false, func(c *ragel.ActionCtx) {
			if len(c.TrackBytes()) <= 512 {
				c.EnterSubMachine(id)
				c.TrackState(id).(*sourceExcerpt).close = closing
			}
		}, pair[0]+"../")
	}
}

type excerptPhase uint8

const (
	excerptInvalid excerptPhase = iota
	excerptPath
	excerptParent
	excerptSlash
	excerptExtension
	excerptLabel
	excerptRange
	excerptAfterComma
	excerptSpace
	excerptAnnotation
	excerptClose
	excerptEnd
)

type sourceExcerpt struct {
	flag             ragel.FlagID
	close            string
	phase            excerptPhase
	label            [9]byte
	inRange          bool
	lines, highlight bool
	n                int
	rooted           bool
}

func (x *sourceExcerpt) Reset() {
	*x = sourceExcerpt{flag: x.flag, phase: excerptPath}
}

func (x *sourceExcerpt) Step(c *ragel.ActionCtx, b byte) bool {
	if c.MatchStart() >= 512 || !x.advance(b) {
		x.phase = excerptInvalid
		return false
	}
	return true
}

func (x *sourceExcerpt) advance(b byte) bool {
	word := isASCIIAlphaByte(b) || jsonDigit(b) || b == '_'
	switch x.phase {
	case excerptPath: // relative components, then a file with an extension
		switch {
		case b == '.' && x.n == 0 && !x.rooted:
			x.phase = excerptParent
		case b == '/' && x.n > 0:
			x.n = 0
		case b == '.' && x.n > 0:
			x.phase = excerptExtension
			x.n = 0
		case word || (x.n > 0 && b == '-'):
			x.n++
			x.rooted = true
		default:
			return false
		}
	case excerptParent:
		if b != '.' {
			return false
		}
		x.phase = excerptSlash
	case excerptSlash:
		if b != '/' {
			return false
		}
		x.phase = excerptPath
	case excerptExtension:
		if b == ' ' && x.n > 0 {
			x.phase = excerptLabel
			x.n = 0
			return true
		}
		if !isASCIIAlphaByte(b) || x.n >= 8 {
			return false
		}
		x.n++
	case excerptLabel: // a line annotation, such as lines[1:4,6]
		if b == '[' {
			switch string(x.label[:x.n]) {
			case "hl", "highlight":
				if x.highlight {
					return false
				}
				x.highlight = true
			case "ln", "line", "lines":
				if x.lines || x.highlight {
					return false
				}
				x.lines = true
			default:
				return false
			}
			x.phase = excerptRange
			x.inRange = false
			x.n = 0
			return true
		}
		if !isASCIIAlphaByte(b) || x.n >= len(x.label) {
			return false
		}
		x.label[x.n] = b
		x.n++
	case excerptAfterComma:
		x.phase = excerptRange
		if b == ' ' {
			return true
		}
		fallthrough
	case excerptRange:
		if jsonDigit(b) && x.n < 8 {
			x.n++
			return true
		}
		if x.n == 0 {
			return false
		}
		if b == ']' {
			x.phase = excerptSpace
			return true
		}
		if b != ',' && (b != ':' || x.inRange) {
			return false
		}
		x.inRange = b == ':'
		if b == ',' {
			x.phase = excerptAfterComma
		}
		x.n = 0
	case excerptSpace:
		if b != ' ' {
			return false
		}
		x.phase = excerptAnnotation
	case excerptAnnotation:
		// A selection may be followed by one highlight. Keep the
		// original closing delimiter and require both ranges in full.
		if b == 'h' && x.lines && !x.highlight {
			x.phase, x.label[0], x.n = excerptLabel, 'h', 1
			return true
		}
		x.phase = excerptClose
		fallthrough
	case excerptClose:
		if len(x.close) == 0 || x.close[0] != b {
			return false
		}
		x.close = x.close[1:]
		if len(x.close) == 0 {
			x.phase = excerptEnd
		}
	case excerptEnd:
		return b == ' ' || b == '\t' || b == '\n' || b == '\r'
	default:
		return false
	}
	return true
}

func (x *sourceExcerpt) OnEOF(c *ragel.ActionCtx) {
	if x.phase == excerptEnd {
		c.SetFlag(x.flag)
	}
}
