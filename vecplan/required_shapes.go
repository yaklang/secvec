package vecplan

import (
	"strings"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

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
