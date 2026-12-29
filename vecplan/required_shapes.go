package vecplan

import (
	"strings"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Required sub-languages only eliminate impossible reductions. Each
// positive shape still needs its own structural and semantic evidence.
func (c *ContainerPlan) registerLanguages(b *ragel.Builder) {
	c.callable = b.ObservationFlag()

	c.shape = b.ObservationFlag()
	c.escape = b.ObservationFlag()
	c.php = b.ObservationFlag()
	c.links = b.ObservationFlag()
	const arg = "[A-Za-z0-9_.]+(?:\\r|\\\\r)*(?:\\n|\\\\n)"
	if err := b.ObserveSearch("record_languages", []ragel.SearchFlag{
		{Flag: c.callable, Pattern: "[cCi]" + arg + arg},
	}, 256); err != nil {
		panic(err)
	}
	err := b.ObserveSearch("container_forms", []ragel.SearchFlag{

		{Flag: c.tuple, Pattern: tupleLanguage},
		{Flag: c.attr, Pattern: "=[\\x00- ]*['\"]"},
		{Flag: c.dotted, Pattern: "<[A-Za-z_$0-9\\[]+[.][A-Za-z_$0-9]+[.]"},
		{Flag: c.shape, Pattern: "<[^!?/\\x00- ]"},
		{Flag: c.escape, Pattern: "\\\\([uU]00|[xX])[0-9a-fA-F]{2}"},
		{Flag: c.php, Pattern: "[oOcC]:[+]?[0-9]{1,5}:\""},
		{Flag: c.links, Pattern: "=[\\x00- ]*['\"][A-Za-z_$0-9\\[]+[./][A-Za-z_$0-9]+[./]"},
	}, 512)
	if err != nil {
		panic(err)
	}
}

// A token may start at a boundary, at the start of the track or
// immediately after a percent triplet. Interior alphabet substrings
// are not independent record headers. Each prefix needs at least
// ten consecutive envelope symbols before it can become a candidate.
func transportPrefixes() *ragel.LanguageHead {
	var groups [9][]string
	var all []string
	for _, v := range fieldplan.EncodedPrefixes() {
		all = append(all, string(v))
		k := max(0, 10-len(v))
		if len(v) == 4 {
			var head [3]byte
			if decoded := (ragel.Base64Label{}).Decode(v, head[:]); decoded.Status == 0 && decoded.Written == 3 && (head[0] == '(' || head[0] == 'c' || head[0] == 'i') {
				k = 8
			}
		}
		groups[k] = append(groups[k], string(v))
	}
	for _, v := range fieldplan.EncodedRanges() {
		groups[7] = append(groups[7], string([]byte{v.First, v.Second, '[', v.Lo, '-', v.Hi, ']'}))
	}
	all = append(all, groups[7]...)
	const boundary = "(?s:.*(?:[^a-zA-Z0-9]|%..))?"
	var expr []string
	for _, list := range groups {
		if len(list) == 0 {
			expr = append(expr, "[^\\x00-\\x7f]")
			continue
		}
		expr = append(expr, boundary+"(?:"+strings.Join(list, "|")+")")
	}
	expr = append(expr, "(?s:.*)(?:"+strings.Join(all, "|")+")")
	p, err := ragel.CompileASCIIClassifier(expr, 1024)
	if err != nil {
		panic(err)
	}
	q := &ragel.LanguageHead{Starts: p, Capture: encodedRecord()}
	for _, b := range []byte("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=_\r\n%-") {
		q.Continue[b>>6] |= 1 << (b & 63)
	}
	return q
}

// The text protocol needs two identifier lines for a global reference.
// Archive and object labels use an independent dictionary over the same
// derived symbols. A second candidate or ambiguous alphabet stays pending.
func encodedRecord() *ragel.RadixCapture {
	const arg = "[A-Za-z0-9._]+\\r*\\n"
	pattern, err := ragel.CompileASCIIClassifier([]string{"(?s:.*)[ci]" + arg + arg}, 128)
	if err != nil {
		panic(err)
	}
	terms := []ragel.LiteralBit{{Text: "__halt_compiler"}, {Text: "gbmb"}}
	for _, v := range EncodedClassNames() {
		terms = append(terms, ragel.LiteralBit{Text: v})
	}
	classes, err := ragel.CompileLiteralMask(terms)
	if err != nil {
		panic(err)
	}
	q := &ragel.RadixCapture{Open: 1 << 8, Again: 1 << 9, Terms: classes, Form: pattern}
	for _, b := range []byte("\r\n\t") {
		q.Space[b>>6] |= 1 << (b & 63)
	}
	for _, b := range []byte(" %") {
		q.Ambiguous[b>>6] |= 1 << (b & 63)
	}
	return q
}
func encodedSpan(f ragel.LanguageFacts) bool {
	r := f.Embedded
	return f.Bytes >= 12 && (f.Prefix != 0 || r.Seen && (r.Status != 0 || r.Terms[0] != 0 || r.Forms != 0))
}
