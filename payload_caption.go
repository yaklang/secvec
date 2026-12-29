package secvec

import (
	"bytes"
	"unicode"
	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
)

// TextFragment describes a complete, short field. It is evidence for a
// host's field policy, never a verdict or a substitute for output escaping.
type TextFragment uint8

const (
	TextUnclassified TextFragment = iota
	TextSQLCaption
	TextFormulaCaption
	TextMarkupCaption
	// TextScriptExample needs a trusted plain-text field contract. It can
	// be active in a URL, event handler, script or subsequent decoder.
	TextScriptExample
)

// Require a label, an isolated example and explanatory text or an
// unambiguous display format. Never discount on a word or language alone.
// Every branch consumes the entire value, including its punctuation.
var (
	scriptExampleClassifier = func() *ragel.ASCIIClassifier {
		const (
			call  = `(?:alert|confirm|prompt)\([0-9]{1,12}\)`
			event = `on(?:error|load|focus|click)=`
			lt    = `(?:&lt;|&#0*60;|&#x0*3c;)`
			gt    = `(?:&gt;|&#0*62;|&#x0*3e;)`
		)
		element := func(open, close string) string {
			return open + "script" + close + call + open + "/script" + close
		}
		c, err := ragel.CompileASCIIClassifier([]string{
			`(?i:(?:` + event + `|javascript:)?` + call + `|` + element(lt, gt) + `|` + element(`\\u003c`, `\\u003e`) + `)`,
		}, 1024)
		if err != nil {
			panic(err)
		}
		return c
	}()

	// Normalized ASCII caption patterns: each \p{Han} rune is mapped to \x01,
	// fullwidth colon '：' to \x02, and trailing CJK punctuation [。！？] to \x03.
	captionClassifier = func() *ragel.ASCIIClassifier {
		const (
			han  = `\x01`
			col  = `[:\x02]`
			endP = `\x03?`
		)
		c, err := ragel.CompileASCIIClassifier([]string{
			// Bit 0: formulaCaption
			`(?i:` + han + `{2,8}` + col + `?[ \t]+(?:\([a-z][+*/-][a-z]\)=[a-z]|\([a-z]=[0-9]+\)(?:[ \t]+(?:and|or)[ \t]+\([a-z]=[0-9]+\))+))`,
			// Bit 1: sqlCaption
			`(?i:` + han + `{2,10}` + col + `[ \t]*(?:` +
				`[0-9]+[ \t]+(?:and|or|xor)[ \t]+[0-9]+[ \t]*(?:=|!=|<>|[<>]=?)[ \t]*[0-9]+[ \t]+` + han + `{2,24}` +
				`|select[ \t]+(?:\*|[a-z_][a-z0-9_]*)[ \t]+from[ \t]+[a-z_][a-z0-9_]*[ \t]+(?:` + han + `{2,8}[ \t]*[0-9]+(?:ms|s)|where[ \t]+[a-z_][a-z0-9_]*[ \t]*=[ \t]*[0-9]+)` +
				`)` + endP + `)`,
			// Bit 2: markupCaption
			`(?i:(?:` +
				han + `{2,12}[ \t]+javascript:[ \t]+` + han + `{2,24}` +
				`|(?:html[ \t]+)?` + han + `{2,12}` + col + `[ \t]*&lt;/?script&gt;` +
				`|[a-z` + han + `]{2,12}` + col + `[ \t]*[a-z0-9_]*<script>[ \t]+` + han + `{2,24}` +
				`)` + endP + `)`,
		}, 1024)
		if err != nil {
			panic(err)
		}
		return c
	}()
)

func normalizeCaptionASCII(raw []byte, dst []byte) ([]byte, bool) {
	out := dst[:0]
	for len(raw) > 0 {
		b0 := raw[0]
		if b0 < utf8.RuneSelf {
			if b0 >= 1 && b0 <= 3 {
				return nil, false
			}
			out = append(out, b0)
			raw = raw[1:]
			continue
		}
		r, sz := utf8.DecodeRune(raw)
		if r == utf8.RuneError && sz == 1 {
			return nil, false
		}
		switch {
		case unicode.Is(unicode.Han, r):
			out = append(out, 1)
		case r == '：':
			out = append(out, 2)
		case r == '。' || r == '！' || r == '？':
			out = append(out, 3)
		default:
			return nil, false
		}
		raw = raw[sz:]
	}
	return out, true
}

// ClassifyTextFragment expects the complete application value after
// transport decoding, before speculative HTML or JavaScript decoding.
// Do not pass a truncated window, an assembled field or a URL target.
func ClassifyTextFragment(raw []byte) TextFragment {
	if len(raw) < 8 || len(raw) > maxNumericView {
		return TextUnclassified
	}
	if bytes.IndexByte(raw, '(') >= 0 && scriptExampleClassifier.Classify(raw) != 0 {
		return TextScriptExample
	}
	return classifyCaption(raw)
}

func classifyCaption(raw []byte) TextFragment {
	if len(raw) < 10 || len(raw) > maxNumericView {
		return TextUnclassified
	}
	var buf [maxNumericView]byte
	norm, ok := normalizeCaptionASCII(raw, buf[:0])
	if !ok {
		return TextUnclassified
	}
	bits := captionClassifier.Classify(norm)
	switch {
	case bits&1 != 0 && bytes.IndexByte(raw, '=') >= 0 && bytes.IndexByte(raw, '(') >= 0:
		return TextFormulaCaption
	case bits&2 != 0 && raw[0] >= 128:
		return TextSQLCaption
	case bits&4 != 0:
		return TextMarkupCaption
	}
	return TextUnclassified
}

func (s *payloadStream) captionCollision(r *PayloadDetection) bool {
	st := &s.ws.sc.Stats
	if st.HighBytes < 6 || st.BytesTotal != len(s.raw) || st.BytesTotal > maxNumericView ||
		s.ws.mathFoldCount != 0 || !st.ValidUTF8 || st.NullBytes != 0 || st.HasFences || st.B64Len != 0 ||
		st.URLEncBytes != 0 || st.HexUniEsc != 0 || st.BidiMarkHits != 0 || s.sum.inCodeFence || s.sum.outerJSON {
		return false
	}
	switch classifyCaption(s.raw) {
	case TextFormulaCaption:
		return r.Family == ClassCMDi || r.Family == ClassSQLi
	case TextSQLCaption:
		return r.Family == ClassSQLi
	case TextMarkupCaption:
		return r.Family == ClassXSS
	}
	return false
}
