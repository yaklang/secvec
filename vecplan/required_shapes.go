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
	var groups [8][]string
	for _, v := range fieldplan.EncodedPrefixes() {
		k := 10 - len(v)
		if k < 0 {
			k = 0
		}
		groups[k] = append(groups[k], string(v))
	}
	for _, v := range fieldplan.EncodedRanges() {
		groups[7] = append(groups[7], string([]byte{v.First, v.Second, '[', v.Lo, '-', v.Hi, ']'}))
	}
	const boundary = "(?s:.*(?:[^a-zA-Z0-9]|%..))?"
	var expr []string
	for _, list := range groups {
		if len(list) == 0 {
			expr = append(expr, "[^\\x00-\\x7f]")
			continue
		}
		expr = append(expr, boundary+"(?:"+strings.Join(list, "|")+")")
	}
	p, err := ragel.CompileASCIIClassifier(expr, 1024)
	if err != nil {
		panic(err)
	}
	q := &ragel.LanguageHead{Starts: p}
	for _, b := range []byte("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=_\r\n%-") {
		q.Continue[b>>6] |= 1 << (b & 63)
	}
	return q
}

// Records and their eligibility share the same prefix transition.
func encodedSpan(f ragel.LanguageFacts) bool {
	return f.Bytes >= 12 && f.Prefix != 0
}
