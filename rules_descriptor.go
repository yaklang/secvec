package secvec

import "github.com/yaklang/minirehs/ragel"

// Generated Go string constants can split a protobuf descriptor at
// the name tag of a nested record. The string then starts with the
// length and ends immediately after the next record's name tag. This
// is a source-code fragment, never a complete wire message.
//
// Accept a strict subset of field, enum value and message declarations
// followed by a length-delimited record boundary. Reject
// unknown fields, out-of-order values, arbitrary data and trailing text.
func (m *docContextModule) descriptorLiterals(b *ragel.Builder) {
	f := b.Flag("descriptor_literal")
	m.spec.flags.descriptorLiteral = f
	id := b.RegisterTrackState("descriptor_literal", false, func() ragel.TrackState {
		return &descriptorLiteral{flag: f}
	})
	b.OnPrefixTrack(ragel.PrefixSOI, ragel.TrackMaskRaw, false, func(c *ragel.ActionCtx) {
		v := c.TrackBytes()
		if len(v) >= 12 && len(v) <= 512 && v[len(v)-2] == '\\' && v[len(v)-1] == 'n' {
			c.EnterSubMachine(id)
			s := c.TrackState(id).(*descriptorLiteral)
			if !s.Step(c, v[1]) {
				c.ParkSubMachine(id)
			}
		}
	}, `\x`, `\a`, `\b`, `\t`, `\n`, `\v`, `\f`, `\r`, `\"`, `\\`)
}

type descriptorLiteral struct {
	flag                               ragel.FlagID
	phase, escape, high, shift         byte
	left, used, pos                    uint8
	number                             uint32
	initialCap, capitalize, dot        bool
	optional, second, oneof, enumStyle bool
	name                               [63]byte
}

const (
	descriptorLength byte = iota
	descriptorName
	descriptorNumberTag
	descriptorNumber
	descriptorLabelTag
	descriptorLabel
	descriptorTypeTag
	descriptorType
	descriptorPathTag
	descriptorPathLength
	descriptorPath
	descriptorJSONTag
	descriptorJSONLength
	descriptorJSON
	descriptorNext
	descriptorNextLength
	descriptorBoundary
	descriptorDone
	descriptorInvalid
	descriptorOneof
	descriptorEnumValue
	descriptorEnumNext
	descriptorMapLength
	descriptorMapTag
	descriptorMapValue
	descriptorMapNext
)

func (s *descriptorLiteral) Reset() {
	*s = descriptorLiteral{flag: s.flag, escape: 1}
}

func (s *descriptorLiteral) Step(_ *ragel.ActionCtx, c byte) bool {
	if s.phase != descriptorDone && s.unescape(c) {
		return true
	}
	s.phase = descriptorInvalid
	clear(s.name[:])
	return false
}
func (s *descriptorLiteral) OnEOF(c *ragel.ActionCtx) {
	clear(s.name[:])
	if s.phase == descriptorDone && s.escape == 0 && c.Track() == ragel.TrackRaw {
		c.SetFlag(s.flag)
	}
}

func (s *descriptorLiteral) unescape(c byte) bool {
	switch s.escape {
	case 0:
		if c == '\\' {
			s.escape = 1
			return true
		}
		return c >= ' ' && c < 127 && c != '"' && s.accept(c)
	case 1:
		s.escape = 0
		switch c {
		case 'x':
			s.escape = 2
			return true
		case 'a':
			c = 7
		case 'b':
			c = 8
		case 't':
			c = 9
		case 'n':
			c = 10
		case 'v':
			c = 11
		case 'f':
			c = 12
		case 'r':
			c = 13
		case '"', '\\':
		default:
			return false
		}
	case 2, 3:
		n := unhex(c)
		if n < 0 {
			return false
		}
		if s.escape == 2 {
			s.high = byte(n) << 4
			s.escape = 3
			return true
		}
		c = s.high | byte(n)
		s.escape = 0
	}
	return s.accept(c)
}

// Require canonical, positive varints. All supported values fit in 29 bits.
func (s *descriptorLiteral) variable(c byte, max uint32) bool {
	if s.shift >= 28 && c > 1 {
		return false
	}
	s.number |= uint32(c&127) << s.shift
	if s.number > max {
		return false
	}
	if c >= 128 {
		s.shift += 7
		return s.shift < 32
	}
	if c == 0 || s.phase == descriptorNumber && s.number >= 19000 && s.number <= 19999 {
		return false
	}
	if s.phase == descriptorNextLength && s.number < 3 {
		return false
	}
	s.shift, s.number = 0, 0
	s.phase++
	return true
}

func (s *descriptorLiteral) accept(c byte) bool {
	switch s.phase {
	case descriptorLength:
		if c < 2 || int(c) > len(s.name) {
			return false
		}
		s.left = c
	case descriptorName:
		if s.used == 0 {
			if !isASCIIAlphaByte(c) {
				return false
			}
			s.initialCap = c >= 'A' && c <= 'Z'
			s.enumStyle = s.initialCap
		}
		if c >= 'a' && c <= 'z' {
			s.enumStyle = false
		}
		if c == '_' {
			if s.left == 1 || s.capitalize {
				return false
			}
			s.capitalize = true
		} else {
			if !isASCIIAlphaByte(c) && !jsonDigit(c) {
				return false
			}
			if s.capitalize && c >= 'a' && c <= 'z' {
				c -= 'a' - 'A'
			}
			s.capitalize = false
			s.name[s.used] = c
			s.used++
		}
		s.left--
		if s.left != 0 {
			return true
		}
	case descriptorNumberTag:
		// EnumValueDescriptorProto has number at field 2. Restrict this
		// shorter alternative to upper snake case and a small ordinal.
		if c == 0x10 && s.enumStyle && s.used >= 3 {
			s.phase = descriptorEnumValue
			return true
		}
		if c == 0x12 && s.initialCap {
			s.phase = descriptorNextLength
			return true
		}
		if c != 0x18 {
			return false
		}
	case descriptorNumber:
		s.second = s.shift == 0 && c == 2
		return s.variable(c, 1<<29-1)
	case descriptorLabelTag:
		if c != 0x20 {
			return false
		}
	case descriptorLabel:
		s.optional = c == 1
		if c < 1 || c > 3 {
			return false
		}
	case descriptorTypeTag:
		if c != 0x28 {
			return false
		}
	case descriptorType:
		if c < 1 || c > 18 {
			return false
		}
		if c != 10 && c != 11 && c != 14 {
			s.phase = descriptorJSONTag
			return true
		}
	case descriptorPathTag:
		if c != 0x32 {
			return false
		}
	case descriptorPathLength:
		if c < 2 || c > 127 {
			return false
		}
		s.left = c
		s.dot = false
		s.pos = 0
	case descriptorPath:
		if c == '.' {
			if s.dot || s.left == 1 {
				return false
			}
			s.dot = true
		} else {
			if s.pos == 0 || !isASCIIAlphaByte(c) && c != '_' && (s.dot || !jsonDigit(c)) {
				return false
			}
			s.dot = false
		}
		s.pos++
		s.left--
		if s.left != 0 {
			return true
		}
	case descriptorJSONTag:
		// A oneof member has LABEL_OPTIONAL and a single oneof_index
		// before json_name. Zero is a valid index.
		if c == 0x48 && s.optional && !s.oneof {
			s.oneof = true
			s.phase = descriptorOneof
			return true
		}
		if c != 0x52 {
			return false
		}
	case descriptorJSONLength:
		if c != s.used {
			return false
		}
		s.pos = 0
	case descriptorJSON:
		if s.name[s.pos] != c {
			return false
		}
		s.pos++
		if s.pos != s.used {
			return true
		}
	case descriptorNext:
		// A generated map entry ends with optional field 2 named
		// "value", then MessageOptions containing just map_entry=true.
		// Verify the option length, tag, value and next nested type.
		if c == 0x3a && s.optional && s.second && !s.oneof && s.used == 5 && string(s.name[:5]) == "value" {
			s.phase = descriptorMapLength
			return true
		}
		// Field, nested type and extension declarations can each
		// introduce a new length-delimited name.
		if c != 0x12 && c != 0x1a && c != 0x3a {
			return false
		}
	case descriptorOneof:
		if c > 127 {
			return false
		}
		s.phase = descriptorJSONTag
		return true
	case descriptorEnumValue:
		if c > 127 {
			return false
		}
	case descriptorEnumNext:
		if c != 0x12 {
			return false
		}
		s.phase = descriptorNextLength
		return true
	case descriptorMapLength:
		if c != 2 {
			// Preserve the existing declaration-length alternative.
			s.phase = descriptorNextLength
			return s.variable(c, 1<<14-1)
		}
	case descriptorMapTag:
		if c != 0x38 {
			return false
		}
	case descriptorMapValue:
		if c != 1 {
			return false
		}
	case descriptorMapNext:
		if c != 0x1a {
			return false
		}
		s.phase = descriptorNextLength
		return true
	case descriptorNextLength:
		return s.variable(c, 1<<14-1)
	case descriptorBoundary:
		if c != 0x0a {
			return false
		}
	default:
		return false
	}
	s.phase++
	return true
}
