//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Both admission policies consume identical maximal identifier runs,
// adjacent-pair evidence and folded literal facts. Only the delimited
// profile permits escaped separators. An escape is never part of a word.
const (
	wordLetters    byte = 1 << 5
	wordDigits     byte = 1 << 6
	wordUnderscore byte = 1 << 7
	scalarWord          = "[A-Za-z0-9_-]+"
	scalarJoining       = scalarWord + "(?:[.~]" + scalarWord + ")*"
	scalarList          = scalarWord + "(?:[.~|:,]" + scalarWord + ")*"
	scalarEscList       = scalarWord + "(?:(?:[.~|:,]|%(?:7[cC]|3[aA]|2[cC]))" + scalarWord + ")*"
)

var scalarWireForms = fieldplan.CompileWireForms(scalarList, scalarEscList)

var neutralScalarClass = fieldplan.CompileWireForms("(?:[a-zA-Z]+(?:[._-][a-zA-Z]*)?|[._-][a-zA-Z]+)")

const scalarDest ragel.Class = 1

var scalarWordPlan = func() *ragel.TextPlan {
	s := ragel.TextSpec{
		Forms:     fieldplan.CompileWireForms(scalarJoining, "[vV][0-9]+(?:[.][0-9]+)+"),
		WordStats: true,
	}
	for i, literal := range []string{"2852", "2130", "0177", "aced", "127.0.0.1"} {
		s.Words = append(s.Words, ragel.Word{ID: ragel.WordID(i + 1), Text: literal, Match: ragel.WordContains, FoldASCII: true})
	}
	for _, suffix := range []string{".local", ".localhost", ".internal", ".nip.io", ".sslip.io", ".xip.io"} {
		s.Words = append(s.Words, ragel.Word{ID: ragel.WordID(len(s.Words) + 1), Class: scalarDest, Text: suffix, Match: ragel.WordSuffix, FoldASCII: true})
	}
	s.Words = append(s.Words, ragel.Word{ID: ragel.WordID(len(s.Words) + 1), Class: scalarDest, Text: "metadata.goog", Match: ragel.WordExact, FoldASCII: true})
	p, err := ragel.CompileTextPlan(s)
	if err != nil {
		panic(err)
	}
	return p
}()

// Dotted and delimited profiles differ on the loopback spelling. Both
// reject the four single-run literals and the same invalid adjacent pairs.
func joinedWordsOK(r *ragel.TextReader) bool {
	return r.Pairs&(pairAlways|pairRepeated) == 0 && r.Words&15 == 0
}

type joinedScalar struct {
	reservedDestination                        bool
	dotCount, firstDot, lastDot, maxLen        int
	hasTilde, allNumeric, leadingZero, version bool
	tailDigits, tailMixed, zeroOnly            bool
	letters, hasDigit, anyReject               bool
	lastHits                                   byte
}

type scalarProjection struct {
	column scalarColumn
	joinedScalar
	joined, listed bool
	pct            int
}

// The spelling buffers belong to the worker. Only a list profile
// requests a decoded view or origin storage. No field slices are retained.
type scalarSpelling struct {
	column ragel.ColumnReader
	input  [maxDelimitedScalarBytes]byte
	origin [maxDelimitedScalarBytes]uint16
	used   int
}

func (s *scalarSpelling) reset() {
	s.column = ragel.ColumnReader{}
	if s.used > 0 {
		clear(s.input[:s.used])

		clear(s.origin[:s.used])
		s.used = 0
	}
}

func (s *scalarSpelling) project(raw []byte, t *httpFastScalarTables, list, cookie, allowPercent bool) (x scalarProjection) {
	x.allNumeric = true
	x.firstDot, x.lastDot = -1, -1
	hundreds := 0
	x.joined, x.listed = true, list
	v := raw
	r := scalarWordPlan.Start(t.words)
	if list {
		if len(raw) > maxDelimitedScalarBytes {
			return scalarProjection{}
		}
		s.used = max(s.used, len(raw))
		v = s.input[:len(raw)]
		r = scalarWordPlan.StartPercent(t.words, containerPlan, v, s.origin[:len(raw)])
		if r.ObserveSpelling(scalarWireForms, nil) != nil {
			return scalarProjection{}
		}
	}
	if err := r.ObserveColumn(fieldplan.WideColumn(), ragel.FlowContent, &s.column, len(raw)); err != nil {
		return scalarProjection{}
	}
	status := r.Feed(raw, true, func(part ragel.WordSpan) {
		if !x.joined && !x.listed {
			return
		}
		span, known := r.WordSource(part)
		if !known || span.RawEnd-span.RawStart != part.End-part.Start {
			x.joined, x.listed = false, false
			return
		}
		seg := raw[span.RawStart:span.RawEnd]
		last := span.RawEnd == len(raw)
		var before, after byte
		if part.Start != 0 {
			before = v[part.Start-1]
		}
		if !last {
			if part.End >= len(v) {
				x.joined, x.listed = false, false
				return
			}
			after = v[part.End]
		}
		n := len(seg)
		digits := part.Tags&wordNonDigit == 0
		if x.listed && (part.Hits != 0 ||
			after == ':' && !digits && part.Tags&wordUnderscore == 0 ||
			(after == '|' || before == '|') && n <= 10 && isShortCommandActionWord(seg) ||
			before == '.' && (isExecExt(seg) || blockedScalarTail(seg, false) || !digits && n <= 2)) {
			x.listed = false
		}

		// Wire and decoded offsets are identical only up to the first
		// escape. A joined scalar admits no encoded separators.
		if span.RawStart != part.Start {
			x.joined = false
		}
		if part.Start > 0 && x.joined {
			switch before {
			case '.':
				if x.dotCount == 0 {
					x.firstDot = part.Start - 1
				}
				x.dotCount++
				x.lastDot = part.Start - 1
				x.tailDigits = digits
				x.tailMixed = part.Tags&(wordDigits|ragel.Base64WordPunctuation) != 0
			case '~':
				x.hasTilde = true
				x.tailDigits = false
				x.tailMixed = true
				x.allNumeric = false
			default:
				x.joined = false
			}
		}
		x.letters = x.letters || part.Tags&wordLetters != 0
		x.hasDigit = x.hasDigit || part.Tags&wordDigits != 0
		x.maxLen = max(x.maxLen, n)
		x.lastHits = part.Hits
		if digits {
			x.leadingZero = x.leadingZero || n > 1 && seg[0] == '0'
			if (!last || part.Start > 0) && string(seg) == "254" {
				x.joined, x.listed = false, false
			}
			if !last && string(seg) == "100" {
				hundreds++
				if hundreds >= 2 {
					x.joined = false
				}
			} else {
				hundreds = 0
			}
			return
		}
		hundreds = 0
		x.allNumeric = false
		if ragel.Base64WordPreview(seg, part.Tags) {
			x.joined, x.listed = false, false
			return
		}
		if last && part.Start == 0 {
			return
		}
		if !isStrictCleanUUIDOrHex(seg) || hasACEDPrefix(seg) {
			if hasCaseSensitiveB64Magic(seg) || n >= 12 && findBase64DeserCandidateIdx(seg) >= 0 {
				x.joined, x.listed = false, false
				return
			}
			x.anyReject = x.anyReject || part.Hits&(wordBaseHit|wordPathHit) != 0
		}
	})
	f, ready := r.Column()
	if status != 0 || !ready {
		return scalarProjection{column: scalarColumn{source: ragel.ColumnFacts{Distribution: ragel.Distribution{Width: len(raw)}}}}
	}
	x.column.source = f
	if !f.Distribution.Complete || !joinedWordsOK(&r) {
		return scalarProjection{column: x.column}
	}
	x.version = r.Forms&2 != 0
	x.zeroOnly = r.Mask[0]&(uint64(0x3fe)<<'0') == 0
	x.reservedDestination = r.Classes&scalarDest != 0
	x.joined = x.joined && r.Forms&1 != 0 && r.Words&16 == 0 && r.Bytes == len(raw)
	if x.listed {
		m := &r.Mask
		colon, comma, pipe := maskHas(m, ':'), maskHas(m, ','), maskHas(m, '|')
		x.pct = (len(raw) - r.Bytes) / 2
		x.listed = r.WireForms&2 != 0 && (allowPercent || r.WireForms&1 != 0) &&
			(cookie || !pipe && !maskHas(m, '~') && (!colon || comma)) &&
			(pipe || colon || comma) && r.Bytes >= 3 &&
			(x.pct != 0 || len(raw) < 12 || findBase64DeserCandidateIdx(raw) < 0)
		if x.listed && x.pct > 0 {
			x.column.selected, x.listed = r.ViewSketch()
			x.column.escapes = x.pct
		}
	}
	return
}

type scalarAdmission struct {
	kind           scalarKind
	strict, listed bool
	column         scalarColumn
}

func (w *HTTPRegionWorkspace) httpScalarAdmission(index int, raw []byte, allowRecurringHdr, lists bool) (out scalarAdmission) {
	kind, ok := w.joinedScalarScope(index, raw, allowRecurringHdr)
	if ok && kind != joinedPending {
		c := readScalarColumn(raw)
		return scalarAdmission{kind: kind, strict: c.complete(), column: c}
	}
	var list, allowPercent bool
	if lists {
		list, allowPercent = w.delimitedScope(index, raw)
	}
	if !ok && !list {
		return
	}
	t := getHTTPFastScalarTables(w.engine)
	x := w.scalarSpelling.project(raw, t, list, w.frame.batch.slots[index].loc == LocCookie, allowPercent)
	out.column = x.column
	if ok && x.joined {
		out.kind, out.strict = w.joinedAdmission(index, raw, t, &x.joinedScalar)
	}
	out.listed = x.listed
	return
}

// A field subscribed to the text reader has already produced all
// terminal evidence, including a negative or incomplete result.
func (w *HTTPRegionWorkspace) scalarCandidates(index int, raw []byte, extended, recurring, lists bool) (terminal, scalarAdmission) {
	if extended && len(raw) > 0 && len(raw) <= maxHTTPFastScalarBytes {
		out := w.httpScalarAdmission(index, raw, recurring, lists)
		if out.column.source.Distribution.Width > 0 {
			return out.column.terminal(), out
		}
	}
	return readTerminal(raw), scalarAdmission{}
}

const joinedPending scalarKind = 255

func (w *HTTPRegionWorkspace) isStrictCleanHTTPFastScalar(index int, raw []byte, allowRecurringHdr bool) (scalarKind, bool) {
	a := w.httpScalarAdmission(index, raw, allowRecurringHdr, false)
	return a.kind, a.strict
}

var shortActionForms = fieldplan.CompileWireForms("(?i:id|sh|ls|nc|cp|mv|rm|dd|ps|zsh|php|env|pwd|dig|bash|pwsh|perl|ruby|curl|wget|ping|ncat|echo|uname|socat|python|whoami|getent|printf|netstat|hostname|ifconfig|ipconfig|nslookup|powershell)")
var scalarTailForms = fieldplan.CompileWireForms("(?i:yml|ini|cnf|cfg|xml|php|env|key|pem|sql|log|bak|old|swp|sav|com|net|org|fun|pro|tld|yaml|json|conf|save|toml|goog|live|site|local|tfvars|google|online|sqlite)", "(?i:class|cloud|xhtml|shtml|phtml)")

func isShortCommandActionWord(b []byte) bool {
	return len(b) >= 2 && len(b) <= 10 && shortActionForms.Classify(b) != 0
}

func blockedScalarTail(tail []byte, identifier bool) bool {
	if len(tail) < 3 || len(tail) > 6 {
		return false
	}
	form := scalarTailForms.Classify(tail)
	return form&1 != 0 || !identifier && form&2 != 0
}

func isBlockedIdentTail(tail []byte) bool { return blockedScalarTail(tail, true) }
