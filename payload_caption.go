package secvec

import (
	"bytes"
	"regexp"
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
	sqlCaption = regexp.MustCompile(`(?i)^[\p{Han}]{2,10}[:：][ \t]*(?:` +
		`[0-9]+[ \t]+(?:and|or|xor)[ \t]+[0-9]+[ \t]*(?:=|!=|<>|[<>]=?)[ \t]*[0-9]+[ \t]+[\p{Han}]{2,24}` +
		`|select[ \t]+(?:\*|[a-z_][a-z0-9_]*)[ \t]+from[ \t]+[a-z_][a-z0-9_]*[ \t]+(?:[\p{Han}]{2,8}[ \t]*[0-9]+(?:ms|s)|where[ \t]+[a-z_][a-z0-9_]*[ \t]*=[ \t]*[0-9]+)` +
		`)[。！？]?$`)
	formulaCaption = regexp.MustCompile(`(?i)^[\p{Han}]{2,8}[:：]?[ \t]+(?:\([a-z][+*/-][a-z]\)=[a-z]|\([a-z]=[0-9]+\)(?:[ \t]+(?:and|or)[ \t]+\([a-z]=[0-9]+\))+)$`)
	markupCaption  = regexp.MustCompile(`(?i)^(?:` +
		`[\p{Han}]{2,12}[ \t]+javascript:[ \t]+[\p{Han}]{2,24}` +
		`|(?:html[ \t]+)?[\p{Han}]{2,12}[:：][ \t]*&lt;/?script&gt;` +
		`|[a-z\p{Han}]{2,12}[:：][ \t]*[a-z0-9_]*<script>[ \t]+[\p{Han}]{2,24}` +
		`)[。！？]?$`)
	scriptExample = func() *regexp.Regexp {
		const (
			call  = `(?:alert|confirm|prompt)\([0-9]{1,12}\)`
			event = `on(?:error|load|focus|click)=`
			lt    = `(?:&lt;|&#0*60;|&#x0*3c;)`
			gt    = `(?:&gt;|&#0*62;|&#x0*3e;)`
		)
		element := func(open, close string) string {
			return open + "script" + close + call + open + "/script" + close
		}
		return regexp.MustCompile(`(?i)^(?:(?:` + event + `|javascript:)?` + call +
			`|` + element(lt, gt) + `|` + element(`\\u003c`, `\\u003e`) + `)$`)
	}()
)

// ClassifyTextFragment expects the complete application value after
// transport decoding, before speculative HTML or JavaScript decoding.
// Do not pass a truncated window, an assembled field or a URL target.
func ClassifyTextFragment(raw []byte) TextFragment {
	if len(raw) < 8 || len(raw) > maxNumericView {
		return TextUnclassified
	}
	if bytes.IndexByte(raw, '(') >= 0 && scriptExample.Match(raw) {
		return TextScriptExample
	}
	return classifyCaption(raw)
}

func classifyCaption(raw []byte) TextFragment {
	if len(raw) < 10 || len(raw) > maxNumericView {
		return TextUnclassified
	}
	switch {
	case bytes.IndexByte(raw, '=') >= 0 && bytes.IndexByte(raw, '(') >= 0 && formulaCaption.Match(raw):
		return TextFormulaCaption
	case raw[0] >= 128 && sqlCaption.Match(raw):
		return TextSQLCaption
	case markupCaption.Match(raw):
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
