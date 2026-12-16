package secvec

import (
	"bytes"
	"math/bits"
	"unicode"
	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
)

// Discarding a document candidate is only safe when its citation
// accounts for all the unfenced evidence. An active chain can also
// represent an unfinished prefix, so check actual completions.
func onlyDocumentHits(sc *ragel.Scratch, tr ragel.TrackKind, allowed uint64) bool {
	for v := sc.TrackActiveChainMask(tr) &^ allowed; v != 0; v &= v - 1 {
		if sc.TrackUnfencedHits(tr, ragel.ChainID(bits.TrailingZeros64(v))) > 0 {
			return false
		}
	}
	return true
}

// Capture only relevant literal positions on the raw track. Losing even
// one position (including a ninth occurrence) disables disambiguation.
type documentCitations struct {
	at      [8]uint16
	n       uint8
	formats uint16
}

func (m *docContextModule) documentCitations(b *ragel.Builder) {
	doc := m.spec.subs.docCtx
	record := func(c *ragel.ActionCtx) {
		if c.Track() != ragel.TrackRaw || c.InCodeFence() {
			return
		}
		d := &c.TrackState(doc).(*docContextTrackState).citations
		i := c.MatchStart()
		if int(d.n) >= len(d.at) || uint(i) > 65535 {
			d.n = uint8(len(d.at) + 1)
			return
		}
		d.at[d.n] = uint16(i)
		d.n++
	}
	b.OnMatch(b.Lit("$(which "), record)
	b.OnMatch(b.LitI("case when "), record)
	b.OnMatch(b.Lit("}}}\""), func(c *ragel.ActionCtx) {
		if c.Track() != ragel.TrackRaw || c.InCodeFence() || !formatArgument(c.Lookbehind(40)) {
			return
		}
		d := &c.TrackState(doc).(*docContextTrackState).citations
		if d.formats < 65535 {
			d.formats++
		}
	})
}

// Formatting tables often emit a TeX command or a sub/superscript
// followed by a braced positional argument. Check the complete quoted
// atom ending in the observed three closing braces and closing quote.
func formatArgument(prefix []byte) bool {
	prefix = bytes.TrimSuffix(prefix, []byte("}"))
	n := len(prefix)
	if n < 6 || !jsonDigit(prefix[n-1]) || string(prefix[n-4:n-1]) != "{{{" {
		return false
	}
	head := prefix[:n-4]
	if head[len(head)-2] == '"' && (head[len(head)-1] == '_' || head[len(head)-1] == '^') {
		return true
	}
	i := len(head)
	for i > 0 && isASCIIAlphaByte(head[i-1]) {
		i--
	}
	return i < len(head) && i >= 3 && string(head[i-3:i]) == `"\\`
}

func (s *payloadStream) documentReference(p *Prediction, other uint64) bool {
	sc, m, id := s.ws.sc, &s.sum, &s.engine.ids
	st := &sc.Stats
	if m.inCodeFence || m.needleFromDecoded || m.dominantChainID < 0 || st.HasFences || st.NullBytes != 0 ||
		st.B64Len != 0 || st.BidiMarkHits != 0 || !st.ValidUTF8 || st.BytesTotal != len(s.bytes) {
		return false
	}
	const raw = ragel.TrackRaw
	c := ragel.ChainID(m.dominantChainID)
	if (c == id.cmdWinPS || c == id.cmdShellExec) && other == 0 && sc.TrackHasFlag(raw, s.engine.flags.annotatedLiterals) {
		return s.annotatedCommand(c)
	}
	switch c {
	case id.sstiExprGadget, id.sstiReflect:
		if st.HasDecoded || st.Freq[':']+st.Freq['='] == 0 ||
			sc.TrackHasFlag(raw, s.engine.flags.templateOperand) || sc.TrackSlot(raw, s.engine.slots.arithProbeScore) > 0 {
			return false
		}
		ctx, _ := sc.TrackSubState(raw, s.engine.subs.docCtx).(*docContextTrackState)
		if ctx == nil {
			return false
		}
		n := int(ctx.citations.formats)
		return n >= 2 && st.QuotesDouble >= n*2 && n == int(sc.TrackUnfencedHits(raw, id.sstiReflect)) &&
			int(sc.TrackUnfencedHits(raw, id.sstiExprGadget)) <= n &&
			onlyDocumentHits(sc, raw, other|1<<id.sstiExprGadget|1<<id.sstiReflect)
	case id.cmdShellExec, id.sqlErrorSys, id.sqlSelectFrom:
		if st.HasDecoded || m.hardExploit || p.IsAttack && p.Label != ClassSQLi && p.Label != ClassCMDi {
			return false
		}
	default:
		return false
	}
	ctx, _ := sc.TrackSubState(raw, s.engine.subs.docCtx).(*docContextTrackState)
	if ctx == nil {
		return false
	}
	x := &ctx.citations
	if x.n == 0 || int(x.n) > len(x.at) {
		return false
	}
	commands := int(sc.TrackUnfencedHits(raw, id.cmdShellExec))
	topics := int(sc.TrackUnfencedHits(raw, id.sqlErrorSys))
	if commands+topics != int(x.n) {
		return false
	}
	allowed := other | 1<<id.cmdShellExec | 1<<id.sqlErrorSys
	if sql, ok := unfencedSpan(sc, raw, id.sqlSelectFrom); ok {
		kw, found := unfencedSpan(sc, raw, id.sqlErrorSys)
		return found && topics == 1 && commands == 0 && p.IsAttack && p.Label == ClassSQLi &&
			onlyDocumentHits(sc, raw, allowed|1<<id.sqlSelectFrom) && captionedQuery(s.bytes, kw, sql)
	}
	if !onlyDocumentHits(sc, raw, allowed) || m.docArticleSignal < .40 && x.n < 2 {
		return false
	}
	for _, pos := range x.at[:x.n] {
		a := int(pos)
		if a >= len(s.bytes) {
			return false
		}
		if s.bytes[a] == '$' {
			if !inlineToolPath(s.bytes, a) {
				return false
			}
			commands--
		} else {
			if !topicLine(s.bytes, a) {
				return false
			}
			topics--
		}
	}
	return commands == 0 && topics == 0
}

// The glued command detector fires on a two-letter prefix. A lookup of
// one tool as an option value in a closed inline example is a different
// role. Exclude further shell operators or nested substitutions.
func inlineToolPath(b []byte, start int) bool {
	const lookup = "$(which "
	if start < 5 || b[start-1] != ' ' || !bytes.HasPrefix(b[start:], []byte(lookup)) {
		return false
	}
	a := start - 2
	for a >= 0 && start-a <= 48 && b[a] != '`' {
		if !commandExampleByte(b[a]) {
			return false
		}
		a--
	}
	if a < 0 || b[a] != '`' || a > 0 && !trimWSLUT[b[a-1]] || !isASCIIAlphaByte(b[a+1]) ||
		b[start-4] != ' ' || b[start-3] != '-' || !isASCIIAlphaByte(b[start-2]) {
		return false
	}
	i := start + len(lookup)
	name := i
	for i < len(b) && i-name < 32 && (isASCIIAlphaByte(b[i]) || jsonDigit(b[i]) || b[i] == '-') {
		i++
	}
	if i == name || i >= len(b) || b[i] != ')' || !isASCIIAlphaByte(b[name]) {
		return false
	}
	for i++; i < len(b) && i-name < 96; i++ {
		if b[i] == '`' {
			return true
		}
		if !commandExampleByte(b[i]) {
			return false
		}
	}
	return false
}

func commandExampleByte(c byte) bool {
	return isASCIIAlphaByte(c) || jsonDigit(c) || c == ' ' || c == '-' || c == '_' || c == '.' || c == '/'
}

// A conditional keyword in a title or glossary entry has no operands.
// Check both ends of the same line and reject operators and values.
func topicLine(b []byte, a int) bool {
	start := b[max(0, a-48):a]
	if i := bytes.LastIndexByte(start, '\n'); i >= 0 {
		start = start[i+1:]
	} else if len(start) != a {
		return false
	}
	end := b[a:min(len(b), a+64)]
	if i := bytes.IndexByte(end, '\n'); i >= 0 {
		end = end[:i]
	} else if a+len(end) != len(b) {
		return false
	}
	end = bytes.TrimSuffix(end, []byte{'\r'})
	if !httpHasPrefixFold(end, "case when ") {
		return false
	}
	end = end[len("case when "):]
	if string(start) == "**" && bytes.HasSuffix(end, []byte("**")) {
		end = end[:len(end)-2]
	} else if !bytes.HasPrefix(start, []byte("- ")) || !plainCaption(start[2:]) {
		return false
	}
	return plainCaption(end)
}

func plainCaption(b []byte) bool {
	letter := false
	for len(b) > 0 {
		c, n := utf8.DecodeRune(b)
		if unicode.IsLetter(c) {
			letter = true
		} else if c != ' ' && c != ':' && c != '：' {
			return false
		}
		b = b[n:]
	}
	return letter
}

func captionedQuery(b []byte, keyword, query payloadSpan) bool {
	if !httpEqualFold(b[keyword.from:keyword.to], "case when ") || keyword.to+1 != query.from || b[keyword.to] != '(' ||
		!httpHasSuffixFold(b[query.from:query.to], "where ") {
		return false
	}
	label := b[max(0, keyword.from-64):keyword.from]
	label = label[bytes.LastIndexByte(label, '\n')+1:]
	rest := b[query.to:min(len(b), query.to+128)]
	if i := bytes.IndexByte(rest, '\n'); i >= 0 {
		rest = rest[:i]
	} else if query.to+len(rest) != len(b) {
		return false
	}
	return bytes.HasPrefix(label, []byte("**")) && bytes.Contains(label, []byte("**`")) &&
		len(rest) > 0 && rest[len(rest)-1] == '`'
}
