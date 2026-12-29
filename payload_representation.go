package secvec

import (
	"github.com/yaklang/minirehs/ragel"
)

const (
	displaySigRepr = iota
	displaySigStr
	displaySigReturn
)

var displayMethodPrefixPlan = func() *ragel.BytePatternPlan {
	p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
		Patterns: []ragel.BytePattern{
			{ID: displaySigRepr, Text: "def __repr__(self):\n"},
			{ID: displaySigStr, Text: "def __str__(self):\n"},
			{ID: displaySigReturn, Text: "return "},
		},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

// Some display methods name the type of the object being printed. The
// classifier sees the same reflection cue as in a dynamic template.
// Bind it to the receiver of a complete, single-return representation
// method, and account for every other formatting argument.
func displayMethod(b []byte) int {
	if len(b) < 40 || len(b) > ragel.MaxLayoutBytes {
		return 0
	}
	i := 0
	for i < 16 && b[i] == ' ' {
		i++
	}
	sigLen := 0
	switch displayMethodPrefixPlan.MatchPrefix(b[i:]) & ((1 << displaySigRepr) | (1 << displaySigStr)) {
	case 1 << displaySigRepr:
		sigLen = len("def __repr__(self):\n")
	case 1 << displaySigStr:
		sigLen = len("def __str__(self):\n")
	default:
		return 0
	}
	j := i + sigLen
	for j < len(b) && j < i+sigLen+24 && b[j] == ' ' {
		j++
	}
	if indent := j - i - sigLen; indent > i && displayMethodPrefixPlan.MatchPrefix(b[j:])&(1<<displaySigReturn) != 0 {
		return j + 7
	}
	return 0
}

func (s *payloadStream) typeDisplay() bool {
	const tr = ragel.TrackRaw
	const mask = 1<<(DimPrimTemplateExpr-24) | 1<<(Dim2xSubSSTIEngine-24)
	e, sc := s.engine, s.ws.sc
	id, st := e.ids.sstiReflect, &sc.Stats
	if s.pre.active != mask || s.sum.dominantChainID != int(id) || s.sum.hardExploit || s.sum.hasEnc || s.sum.inCodeFence || s.sum.packerSignal != 0 ||
		len(s.bytes) != len(s.raw) || len(s.bytes) != st.BytesTotal || st.HasDecoded || st.HasFences || st.HighBytes+st.NullBytes+st.Ctrls+st.B64Len != 0 ||
		st.Freq['\n'] != 1 || st.LexUnclosedQuote || st.RawBracketImb != 0 || sc.TrackChainHits(tr, id) != 1 || sc.HasFlag(e.flags.commandAction) || sc.HasFlag(e.flags.hardXSS) {
		return false
	}
	var only [ragel.DirtyChainWords]uint64
	only[id>>6] = 1 << (id & 63)
	if sc.TrackActiveChainWords(tr) != only {
		return false
	}
	at := displayMethod(s.bytes)
	first, end := sc.TrackUnfencedSpan(tr, id)
	if at == 0 || int(first) < at || end-first != int32(len("__class__")) || first != s.sum.needleRelFrom || end != s.sum.needleRelTo {
		return false
	}
	p := displayCursor{valueCursor: valueCursor{argumentLayout: argumentLayout{s.bytes, sc.TrackRuns(tr)}}, hit: int(first)}
	for p.i < p.runs.Len() && p.mark(p.i) < at {
		p.i++
	}
	return p.i > 0 && p.mark(p.i-1)+1 == at && p.format() && p.bound && p.i+1 == p.runs.Len() && len(p.at(p.i).text) == 0
}

type displayCursor struct {
	valueCursor
	hit   int
	bound bool
}

// Consume a single, exact alphanumeric run.
func (p *displayCursor) token(name string) bool {
	if p.word || string(p.at(p.i).text) != name {
		return false
	}
	p.word = true
	return true
}

func (p *displayCursor) special(name string) bool {
	return p.take('_') && p.take('_') && p.token(name) && p.take('_') && p.take('_')
}

func (p *displayCursor) member() bool {
	if !p.token("self") || !p.take('.') {
		return false
	}
	if p.mark(p.i) == p.hit {
		if !p.special("class") || !p.take('.') {
			return false
		}
		name := string(p.at(p.i + 2).text)
		p.bound = (name == "name" || name == "qualname") && p.special(name)
		return p.bound
	}
	// Other values must be ordinary attributes of the same receiver.
	return len(p.ident()) != 0 && (!p.take('.') || len(p.ident()) != 0)
}

func (p *displayCursor) format() bool {
	inline := p.token("f")
	quote := p.at(p.i).after
	if quote != '"' && quote != '\'' || !p.take(quote) {
		return false
	}
	var slots int
	var style byte
	for {
		r := p.at(p.i)
		p.word = true
		if p.take(quote) {
			break
		}
		switch r.after {
		case '{':
			if style == '%' || !p.take('{') {
				return false
			}
			style = '{'
			if inline {
				if !p.member() || p.take('!') && !p.token("r") && !p.token("s") {
					return false
				}
			}
			if !p.take('}') {
				return false
			}
			slots++
		case '%':
			if inline || style == '{' || !p.take('%') || !p.token("s") && !p.token("r") {
				return false
			}
			style = '%'
			slots++
		case ' ', ':', ',', '-', '(', ')', '<', '>', '=', '_', '.':
			p.take(r.after)
		default:
			return false
		}
	}
	if slots == 0 {
		return false
	}
	if inline {
		return true
	}
	if style == '%' {
		if !p.take(' ') || !p.take('%') || !p.take(' ') {
			return false
		}
	} else if !p.take('.') || !p.token("format") {
		return false
	}
	if !p.take('(') {
		return false
	}
	for i := 0; i < slots; i++ {
		if i > 0 && !p.comma() || !p.member() {
			return false
		}
	}
	return p.take(')')
}
