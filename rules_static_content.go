package secvec

import (
	"unicode"
	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
)

// Install a dormant machine. Its input is the suffix *after* the
// case-sensitive prefix. No positive verdict is available before EOF.
func literalSuffix(b *ragel.Builder, name, prefix, expr string) ragel.FlagID {
	flag := b.Flag(name)
	id, err := b.DefineASCIIDFA(name, false, expr, 192, ragel.EffectSetFlag(flag))
	if err != nil {
		panic(name + ": " + err.Error())
	}
	// Older minirehs releases run the same action through Go.
	if native, ok := any(b).(interface {
		PrefixEnterDFA(ragel.PrefixMode, ragel.TrackMask, bool, ragel.DFAID, ...string)
	}); ok {
		native.PrefixEnterDFA(ragel.PrefixTrimSOI, ragel.TrackMaskRaw, false, id, prefix)
	} else {
		b.OnPrefixTrack(ragel.PrefixTrimSOI, ragel.TrackMaskRaw, false, func(c *ragel.ActionCtx) {
			c.EnterDFA(id)
		}, prefix)
	}
	return flag
}

// Recognize whole source fragments only. No substring inside a larger
// input is allowed to act as a literal, even if a previous match closed.
func (m *docContextModule) staticContent(b *ragel.Builder) {
	f := &m.spec.flags
	f.escapedWord = b.Flag("escaped_word")
	// Require non-Latin-1 codepoints (> U+00FF) directly in the SOI trie so
	// ASCII \u00XX evasion spellings never yield out of C99 Batch8.
	const nonZeroHex = "123456789ABCDEFabcdef"
	var escPrefixes [2 * len(nonZeroHex)]string
	for i := 0; i < len(nonZeroHex); i++ {
		h := nonZeroHex[i : i+1]
		escPrefixes[i] = `\u` + h
		escPrefixes[len(nonZeroHex)+i] = `\u0` + h
	}
	b.OnPrefixTrack(ragel.PrefixSOI, ragel.TrackMaskRaw, false, func(c *ragel.ActionCtx) {
		if matchEscapedWord(c.TrackBytes()) {
			c.SetFlag(f.escapedWord)
		}
	}, escPrefixes[:]...)
	f.clockMember = literalSuffix(b, "clock_member", `"`,
		`[a-zA-Z][a-zA-Z_0-9]{0,62}":[ \t]*"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(Z|[+-]\d{2}:\d{2})",?[ \t\n\r\v\f]*`)

	// Component source with exported properties only. Do not accept
	// attributes on the script, arbitrary initializers or free statements.
	const ws = `[ \t\r\n]*`
	const scalar = `(?:true|false|null|[0-9]+|"[A-Za-z0-9 _-]*"|'[A-Za-z0-9 _-]*'|\[\]|\{\})`
	const assign = `=` + ws + scalar + ws
	const name = `[ \t]+[a-zA-Z_][a-zA-Z_0-9]*` + ws
	const prop = `export[ \t]+(?:let` + name + `(?:` + assign + `)?|const` + name + assign + `);`
	f.exportedProps = literalSuffix(b, "exported_props", "<script>", ws+`(?:`+prop+ws+`)+</script>`+ws)

	// Quantity labels also accept units written in non-ASCII scripts.
	// TrackRaw buffers are complete, so evaluate directly without waking a sub-machine.
	f.quantityLabel = b.Flag("quantity_label")
	var names [26]string
	for i := range names {
		names[i] = string([]byte{'{', 'a' + byte(i)})
	}
	b.OnPrefixTrack(ragel.PrefixTrimSOI, ragel.TrackMaskRaw, true, func(c *ragel.ActionCtx) {
		buf := c.TrackBytes()
		if len(buf) <= 256 && matchQuantityLabel(buf[c.MatchEnd():]) {
			c.SetFlag(f.quantityLabel)
		}
	}, names[:]...)
}

// A localizable quantity label, such as "{count} / {total} files".
// Both placeholders must be simple names. The unit is a single word.
type quantityLabel struct {
	state, n  int
	want      string
	runeBytes [utf8.UTFMax]byte
	width     int
}

const (
	quantityFirst = iota
	quantitySecond
	quantityUnit
	quantityText
	quantityTail
)

// The prefix already consumed the first ASCII letter of the first name.
func matchQuantityLabel(rem []byte) bool {
	x := quantityLabel{state: quantityFirst, n: 1}
	for i := 0; i < len(rem); i++ {
		if !x.consume(rem[i]) {
			return false
		}
	}
	return x.width == 0 && (x.state == quantityText || x.state == quantityTail)
}

func (x *quantityLabel) consume(b byte) bool {
	if len(x.want) != 0 {
		if x.want[0] != b {
			return false
		}
		x.want = x.want[1:]
		return true
	}
	switch x.state {
	case quantityFirst, quantitySecond:
		if isASCIIAlphaByte(b) || x.n > 0 && (b == '_' || jsonDigit(b)) {
			x.n++
			return x.n <= 63
		}
		if x.n == 0 || b != '}' {
			return false
		}
		if x.state == quantityFirst {
			x.want, x.state, x.n = " / {", quantitySecond, 0
		} else {
			x.want, x.state = " ", quantityUnit
		}
	case quantityTail:
		return trimWSLUT[b]
	case quantityUnit, quantityText:
		if x.width != 0 || b >= utf8.RuneSelf {
			x.runeBytes[x.width] = b
			x.width++
			if !utf8.FullRune(x.runeBytes[:x.width]) {
				return true
			}
			r, size := utf8.DecodeRune(x.runeBytes[:x.width])
			if size != x.width || !unicode.IsLetter(r) {
				return false
			}
			x.width = 0
		} else if x.state == quantityText && trimWSLUT[b] {
			x.state = quantityTail
			return true
		} else if !isASCIIAlphaByte(b) {
			return false
		}
		x.state = quantityText
	default:
		return false
	}
	return true
}

// The generic decoder preserves non-Latin-1 JSON escapes. Repeated
// backslashes can then look like a redirect. Validate the whole spelling
// from a leading \u through EOF, without changing the decoded stream.
func matchEscapedWord(buf []byte) bool {
	n := len(buf)
	if n < 6 || n%6 != 0 {
		return false
	}
	for i := 0; i < n; i += 6 {
		if buf[i] != '\\' || buf[i+1] != 'u' {
			return false
		}
		var r rune
		for j := 2; j < 6; j++ {
			d := unhex(buf[i+j])
			if d < 0 {
				return false
			}
			r = r<<4 | rune(d)
		}
		if r <= 255 || !unicode.IsLetter(r) {
			return false
		}
	}
	return true
}
