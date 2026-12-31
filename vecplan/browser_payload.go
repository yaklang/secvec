package vecplan

import (
	"sync"

	"github.com/yaklang/minirehs/ragel"
)

// Browser evidence is subscribed on the effective text view. The framing
// plan chooses whether plus and quoted-string escapes have meaning.
const (
	BrowserShiftedFrame uint64 = 1 << iota
	BrowserOriginMessage
)
const (
	webLabel      = `[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?`
	webOrigin     = `https?://(` + webLabel + `[.])+[a-zA-Z]{2,}(:[1-9][0-9]{0,4})?`
	exceptionHead = `(SecurityError \(DOM Exception [0-9]+\): )?Blocked a frame with origin "`
	exceptionGap  = `" from accessing a frame with origin "`
	exceptionTail = `"[.] Protocols, domains, and ports must match[.]?`
)

// Each delimiter is one ASCII code point in a shifted UTF-16BE run.
// Its six-bit groups are 0, c>>4 and the low nibble padded on the right.
// Compute the class literals once, when declaring the browser grammar.
func shiftDelimiter(c byte) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	return `\+` + string([]byte{alphabet[0], alphabet[c>>4], alphabet[(c&15)<<2]}) + "-"
}

var browserForms = sync.OnceValues(func() (*ragel.ASCIIClassifier, error) {
	lt, gt := shiftDelimiter('<'), shiftDelimiter('>')
	const resource = webOrigin + `(/[A-Za-z0-9_./-]*)?`
	quoted := `("` + resource + `"|'` + resource + `')`
	frame := lt + `(?i:iframe)[ \t]+(?i:src)[ \t]*=[ \t]*` + quoted + gt + lt + `(?i:/iframe)` + gt
	return ragel.CompileASCIIClassifier([]string{frame, exceptionHead + webOrigin + exceptionGap + webOrigin + exceptionTail}, 1024)
})

func BrowserForms() (*ragel.ASCIIClassifier, error) { return browserForms() }

// Bind the complete authority spelling, including scheme and port.
// Equality is an independent veto. A pair of valid URLs alone cannot
// establish the two distinct participants of a cross-origin failure.
var sameOrigin = sync.OnceValues(func() (*ragel.PhrasePlan, error) {
	const next = ` from accessing a frame with origin "`
	word := &ragel.PhraseWords{}
	return ragel.CompilePhrase(ragel.PhraseSpec{MaxBytes: 512, States: []ragel.PhraseState{
		{Name: "head", Rules: []ragel.PhraseRule{{Pattern: exceptionHead, Immediate: true, Next: "left"}}},
		{Name: "left", Words: word, Reference: ragel.RememberWord, Rules: []ragel.PhraseRule{{Pattern: webOrigin, On: `"`, Next: "link"}}},
		{Name: "link", Rules: []ragel.PhraseRule{{Pattern: next, Immediate: true, Next: "right"}}},
		{Name: "right", Words: word, Reference: ragel.RequireSameWord, Rules: []ragel.PhraseRule{{Pattern: webOrigin, On: `"`, Next: "end"}}},
		{Name: "end", Rules: []ragel.PhraseRule{{Pattern: `[.] Protocols, domains, and ports must match[.]?`, Output: 1}}},
	}})
})

func EqualOriginPhrase() (*ragel.PhrasePlan, error) { return sameOrigin() }
