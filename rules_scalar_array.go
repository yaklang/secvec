package secvec

import "github.com/yaklang/minirehs/ragel"

// A scalar array is a data container only if counts, byte lengths,
// nesting and the final delimiter agree. Reject references, objects,
// classes and arbitrary string contents. This recognizer is dormant
// until the track starts with a serialized array.
func (m *docContextModule) scalarArrays(b *ragel.Builder) {
	f := b.Flag("scalar_array")
	m.spec.flags.scalarArray = f
	id := b.RegisterTrackState("scalar_array", false, func() ragel.TrackState { return &scalarArrayState{flag: f} })
	// Require the complete top-level "a:<0..128>:{" header in the SOI trie so
	// ordinary key-value tags like "a:1" or "a:0,b:1" never yield out of C99.
	var prefixes [129]string
	for i := 0; i <= 128; i++ {
		var num [3]byte
		w := len(num)
		v := i
		for {
			w--
			num[w] = '0' + byte(v%10)
			v /= 10
			if v == 0 {
				break
			}
		}
		prefixes[i] = "a:" + string(num[w:]) + ":{"
	}
	b.OnPrefix(ragel.PrefixSOI, false, func(c *ragel.ActionCtx) {
		buf, z := c.TrackBytes(), c.MatchEnd()
		if z < 5 || z > len(buf) || len(buf) > 4096 {
			return
		}
		count := 0
		for i := 2; i < z-2; i++ {
			count = count*10 + int(buf[i]-'0')
		}
		var probe scalarArrayState
		probe.left[0] = count * 2
		probe.depth = 1
		probe.phase = 'v'
		for i := z; i < len(buf); i++ {
			if !probe.step(buf[i]) {
				return
			}
		}
		if c.Track() != ragel.TrackDecoded {
			if probe.phase == '!' {
				c.SetFlag(f)
			}
			return
		}
		c.EnterSubMachine(id)
		s := c.TrackState(id).(*scalarArrayState)
		s.left[0] = count * 2
		s.depth = 1
		s.phase = 'v'
	}, prefixes[:]...)
}

type scalarArrayState struct {
	flag ragel.FlagID
	// Each frame counts keys and values together. Even values need a key.
	left                  [4]int
	depth, number, digits int
	phase, kind           byte
}

func (s *scalarArrayState) Reset() {
	s.depth, s.number, s.digits = 0, 0, 0
	s.phase, s.kind = 'n', 'a'
}

func (s *scalarArrayState) Step(c *ragel.ActionCtx, b byte) bool {
	if c.MatchStart() >= 4096 || !s.step(b) {
		s.phase = 0
		return false
	}
	return true
}

func (s *scalarArrayState) step(b byte) bool {
	switch s.phase {
	case 'n':
		if b >= '0' && b <= '9' {
			// An integer can be a timestamp or an identifier. No part of
			// its magnitude is used for allocation or iteration.
			if s.digits >= 18 || s.digits >= 9 && s.kind != 'i' || s.digits > 0 && s.number == 0 {
				return false
			}
			if s.digits < 9 {
				s.number = s.number*10 + int(b-'0')
			}
			s.digits++
			return true
		}
		if s.digits == 0 {
			return false
		}
		switch s.kind {
		case 'a':
			if b != ':' || s.number > 128 || s.depth >= len(s.left) {
				return false
			}
			s.phase = '{'
		case 's':
			if b != ':' || s.number > 128 {
				return false
			}
			s.phase = '"'
		case 'i', 'b':
			if b != ';' || s.kind == 'b' && s.number > 1 {
				return false
			}
			s.phase = 'v'
		}
	case '{':
		if b != '{' {
			return false
		}
		s.left[s.depth] = s.number * 2
		s.depth++
		s.phase = 'v'
	case 'v':
		left := &s.left[s.depth-1]
		if *left == 0 {
			if b != '}' {
				return false
			}
			s.depth--
			if s.depth == 0 {
				s.phase = '!'
			}
			return true
		}
		if b != 's' && b != 'i' && !(*left%2 == 1 && (b == 'a' || b == 'b')) {
			return false
		}
		*left--
		s.kind, s.phase = b, ':'
	case ':':
		if b != ':' {
			return false
		}
		s.number, s.digits, s.phase = 0, 0, 'n'
	case '"':
		if b != '"' {
			return false
		}
		s.phase = 's'
	case 's':
		if s.number == 0 {
			if b != '"' {
				return false
			}
			s.phase = ';'
			return true
		}
		if !isASCIIAlphaByte(b) && !jsonDigit(b) && b != '_' && b != '-' && b != ' ' {
			return false
		}
		s.number--
	case ';':
		if b != ';' {
			return false
		}
		s.phase = 'v'
	default:
		return false
	}
	return true
}

func (s *scalarArrayState) OnEOF(c *ragel.ActionCtx) {
	if s.phase == '!' {
		c.SetFlag(s.flag)
	}
}
