package secvec

import "github.com/yaklang/minirehs/ragel"

// A bounded scalar can contain an output call whose argument is a
// command substitution with an embedded arithmetic expansion. The command
// chain alone misses this when there is no second command. Keep this
// observation separate from the public chain counts and embeddings.
func (m *docContextModule) computedOutput(b *ragel.Builder) {
	f := b.Flag("computed_output")
	m.spec.flags.computedOutput = f
	id := b.RegisterTrackState("computed_output", false, func() ragel.TrackState {
		return &computedOutput{flag: f}
	})
	b.OnMatch(b.GuardFlagClear(f, b.GuardNotInFence(b.GuardPrevInSet(cbAlphaMask, b.GuardNextInSet(cbSpaceTabMask, ragel.Alt(b.Lit("(\x60echo"), b.Lit("(\x60printf")))))), func(c *ragel.ActionCtx) {
		if isASCIIAlphaByte(c.PrevByte()) && !c.InCodeFence() {
			c.EnterSubMachine(id)
		}
	})
}

type computedOutput struct {
	flag        ragel.FlagID
	phase, size uint8
}

func (s *computedOutput) Reset()                 { s.phase, s.size = 0, 0 }
func (s *computedOutput) OnEOF(*ragel.ActionCtx) {}

func (s *computedOutput) Step(c *ragel.ActionCtx, b byte) bool {
	const (
		separator = iota
		argument
		escape
		expansion
		inner
		first
		operator
		second
		endNumber
		endExpansion
		suffix
		suffixEscape
		closeCall
		terminator
	)
	if s.size >= 192 || (b < ' ' && b != '\t') || b > '~' {
		return false
	}
	s.size++
	// Horizontal space may separate tokens, but cannot split a number,
	// the expansion opener or its closing pair.
	space := b == ' ' || b == '\t'
	if space && (s.phase == first || s.phase == second || s.phase == operator ||
		s.phase == endNumber || s.phase == closeCall || s.phase == terminator) {
		return true
	}
	switch s.phase {
	case separator:
		if !space {
			return false
		}
	case argument, suffix:
		switch b {
		case '\\':
			s.phase++
		case '$':
			if s.phase != argument {
				return false
			}
			s.phase = expansion
		case '\x60':
			if s.phase != suffix {
				return false
			}
			s.phase = closeCall
		case '"', '\'', ';', '|', '&', '(', ')':
			return false
		}
		return true
	case escape, suffixEscape:
		s.phase--
		return true
	case expansion, inner:
		if b != '(' {
			return false
		}
	case first, second:
		if !jsonDigit(b) {
			return false
		}
	case operator:
		if jsonDigit(b) {
			return !trimWSLUT[c.PrevByte()]
		}
		switch b {
		case '+', '-', '*', '/', '%':
		default:
			return false
		}
	case endNumber:
		if jsonDigit(b) {
			return !trimWSLUT[c.PrevByte()]
		}
		if b != ')' {
			return false
		}
	case endExpansion, closeCall:
		if b != ')' {
			return false
		}
	case terminator:
		if b == ';' && !c.InCodeFence() {
			c.SetFlag(s.flag)
		}
		return false
	}
	s.phase++
	return true
}
