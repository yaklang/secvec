package secvec

import "github.com/yaklang/minirehs/ragel"

// Only the decoded index is needed for angle-bracketed recipients.
// Alphabetic call heads already request it through indexArgument.
func indexRecipient(b []byte) bool {
	return len(b) >= 12 && len(b) <= 3*ragel.MaxLayoutBytes && (b[0] == '<' || httpHasPrefixFold(b, "%3c")) &&
		(b[len(b)-1] == '>' || httpHasSuffixFold(b, "%3e"))
}

// A conservative subset of address literals and local delivery names.
// Neither enclosing prose nor a header block is a scalar recipient.
func (p *valueCursor) recipient() bool {
	if !p.take('<') || !p.fieldName() {
		return false
	}
	for p.take('.') {
		if !p.fieldName() {
			return false
		}
	}
	if p.take('@') {
		if !p.fieldName() {
			return false
		}
		for p.take('.') {
			if !p.fieldName() {
				return false
			}
		}
	}
	return p.take('>')
}

// Newline evidence requires a physical escape for each byte. A normal
// multiline message, a literal escape in prose and a partial decode must
// not establish a new header or terminate a comment.
func (p *valueCursor) lineBreak(sc *ragel.Scratch, raw []byte) (int, bool) {
	start := p.mark(p.i)
	if !p.take('\r') || !p.take('\n') {
		return 0, false
	}
	a, b, ok := sc.TrackRawRange(ragel.TrackDecoded, start, start+2)
	return a, ok && b-a == 6 && httpEqualFold(raw[a:b], "%0d%0a")
}

func (p *valueCursor) lineRole(sc *ragel.Scratch, raw []byte) (int, string, string) {
	if p.at(0).after == '<' {
		if !p.recipient() {
			return 0, "", ""
		}
		start, ok := p.lineBreak(sc, raw)
		if !ok {
			return 0, "", ""
		}
		name := p.ident()
		if !(httpEqualFold(name, "cc") || httpEqualFold(name, "bcc") || httpEqualFold(name, "to")) || !p.take(':') {
			return 0, "", ""
		}
		p.take(' ')
		if p.recipient() {
			return start, ClassCRLF, "encoded_recipient_header"
		}
		return 0, "", ""
	}
	// Resolve the call only if the comment introducer and the line
	// ending were both supplied by decoding, followed by a single,
	// closed argument. Never infer a call from a function name alone.
	if !executionCallback(p.ident()) || !p.take(' ') {
		return 0, "", ""
	}
	pos := p.mark(p.i)
	if !p.take('#') || !p.fieldName() {
		return 0, "", ""
	}
	a, b, ok := sc.TrackRawRange(ragel.TrackDecoded, pos, pos+1)
	if !ok || string(raw[a:b]) != "%23" {
		return 0, "", ""
	}
	if _, ok := p.lineBreak(sc, raw); !ok {
		return 0, "", ""
	}
	p.take(' ')
	if p.take('(') && len(p.ident()) > 0 && p.take(')') {
		return 0, ClassCodeWebShell, "encoded_call_boundary"
	}
	return 0, "", ""
}

func (s *payloadStream) lineWitness(r *PayloadDetection) bool {
	sc := s.ws.sc
	st := &sc.Stats
	if st.URLEncBytes < 6 || !st.HasDecoded || r.Alert || r.Prediction.AllowlistVetoed || s.sum.inCodeFence ||
		len(s.bytes) != len(s.raw) || st.BytesTotal != len(s.bytes) || st.NestedLayers != 1 || st.HasFences || st.QueryPlusDecoded ||
		st.HighBytes+st.Ctrls+st.NormHighBytes+st.NullBytes+st.B64Len != 0 || st.NormByteMask[0]&1 != 0 ||
		sc.TrackTotalFenceToggles(ragel.TrackDecoded) != 0 {
		return false
	}
	p := valueCursor{argumentLayout: argumentLayout{sc.NormBytes(), sc.TrackRuns(ragel.TrackDecoded)}}
	if p.runs.Len() < 8 {
		return false
	}
	a, family, role := p.lineRole(sc, s.raw)
	if role == "" || p.i+1 != p.runs.Len() || len(p.at(p.i).text) != 0 {
		return false
	}
	r.Alert, r.Review = true, false
	r.Family, r.Source, r.Risk = family, PayloadFromBehavior, 1
	r.Evidence = PayloadMatch{ByteStart: a, ByteEnd: len(s.raw), Localized: true, Decoded: true, DominantChain: role}
	return true
}
