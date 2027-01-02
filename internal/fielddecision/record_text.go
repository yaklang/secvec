//go:build minirehs_regions

package fielddecision

// RecordText is a provisional string in the bounded record grammar.
// It only describes unescaped ASCII members or array elements.
type RecordText struct {
	Length                                                      int
	Element, Rich, Transfer, Protocol, HTTP                     bool
	Dot, LeadingDot, TrailingDot, RepeatedDot, Terminal         bool
	RepeatedHyphen, Slash, RepeatedSlash, FurtherSlash, Preview bool
}

type RecordCheck uint8

const RecordOK RecordCheck = 0

const (
	RecordDecline RecordCheck = 1 << iota
	RecordPath
	RecordFilename
	RecordResource
)

func (v RecordText) Check() RecordCheck {
	n := v.Length
	if n >= 4 && v.Transfer || v.Dot && (v.RepeatedDot || !v.Element && v.LeadingDot || v.TrailingDot || n >= 3 && v.Terminal) {
		return RecordDecline
	}
	if !v.Element && !v.Rich {
		if n > 128 || v.Preview {
			return RecordDecline
		}
		return RecordOK
	}
	if n > 512 || n >= 4 && v.Protocol || v.RepeatedHyphen || v.FurtherSlash {
		return RecordDecline
	}
	if n > 1 && v.Slash && !v.HTTP {
		if v.RepeatedSlash {
			return RecordDecline
		}
		return RecordPath
	}
	return RecordOK
}

// RecordPathFacts applies only after RecordText.Check requested a path.
// The grammar excludes raw quotes, escapes, percent encodings, controls
// and non-ASCII bytes. Only compound forms with unresolved ordering need
// a byte verifier. A request for verification alone never declines a value.
type RecordPathFacts struct {
	Length                                         int
	SingleDirectories, LongestRepeat, LeafDots     uint16
	Simple, Dot, Chained, EmptyLeaf, DotLeaf       bool
	Root, Several, RootGroup, Tilde, Matrix, Query bool
	Space, Colon, Assignment, Pipe                 bool
}

func (p RecordPathFacts) Check() RecordCheck {
	var check RecordCheck
	if p.Length >= 4 {
		if p.Simple {
			// The terminal spelling was already checked. The remaining
			// simple leaf cases depend on runs or a chain of labels.
			if !p.EmptyLeaf && p.Length >= 200 && (p.LongestRepeat >= 64 || p.SingleDirectories >= 25) {
				return RecordDecline
			}
			if p.Chained {
				return RecordDecline
			}
		} else if p.Dot && (p.Space || p.Matrix || p.Pipe || p.Colon) {
			check |= RecordFilename
		}
	}
	// Outside compound forms the remaining resource checks require a
	// leading slash. The prefix groups need another slash, and a terminal
	// dot or a repeated slash has already declined the record.
	directory := p.Several && (p.Length >= 11 && p.RootGroup || p.Length >= 7 && p.Tilde)
	leaf := p.Dot && (p.Query || p.EmptyLeaf || p.DotLeaf || p.LeafDots >= 2)
	if p.Length >= 3 && (p.Space || p.Colon || p.Assignment || p.Root && (directory || p.Matrix || leaf)) {
		check |= RecordResource
	}
	return check
}
