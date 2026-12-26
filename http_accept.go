package secvec

import (
	"bytes"

	"github.com/yaklang/minirehs/ragel"
)

const acceptWildcard = 1 // The first declared key is the wildcard type.

var acceptMediaKeys = func() *ragel.FieldKeyPlan {
	p, err := ragel.CompileFieldKeyPlan('/', []string{
		"*", "image", "text", "application", "audio", "video",
		"font", "model", "message", "multipart", "haptics",
	})
	if err != nil {
		panic(err)
	}
	return p
}()

// Project the existing codec/name alphabet while locating the subtype.
// Its initial byte has a stricter alphabet than the rest of the token.
var acceptSubtype = func() *ragel.DelimiterPlan {
	var invalid [256]uint16
	for i := range invalid {
		if !isAcceptName([]byte{'a', byte(i)}) {
			invalid[i] = 1
		}
	}
	return ragel.CompileDelimiterPlan(";, \t", "", invalid)
}()

var acceptParameterEnd = ragel.CompileDelimiterPlan(",", "", [256]uint16{})

// isAcceptNegotiation recognizes media ranges with optional weights, audio or
// video codec identifiers, and the signed-exchange version. The whole field
// must match. Commas in quoted codec lists belong to the same media range.
func isAcceptNegotiation(value []byte) bool {
	for {
		item := skipHTTPWhitespace(value)
		id, start := acceptMediaKeys.Prefix(item)
		if id == 0 {
			return false
		}
		n, invalid, _ := acceptSubtype.Span(item[start:])
		if n == 0 || n > 127 {
			return false
		}
		if !(n == 1 && item[start] == '*') && (id == acceptWildcard || invalid != 0 || !isAcceptName(item[start:start+1])) {
			return false
		}
		end := start + n
		rest := skipHTTPWhitespace(item[end:])
		if len(rest) > 0 && rest[0] == ';' {
			params := rest[1:]
			stop, closed := acceptParameterEnd.UnquotedEnd(params, '\'', '"')
			if !closed || !acceptOptions(item[:end], item[:start-1], params[:stop]) {
				return false
			}
			rest = params[stop:]
		}
		if len(rest) == 0 {
			return true
		}
		if rest[0] != ',' {
			return false
		}
		value = rest[1:]
	}
}

func acceptOptions(media, typ, params []byte) bool {
	option, weight, hasWeight := bytes.Cut(params, []byte(";"))
	option = bytes.Trim(option, " \t")
	if isAcceptWeight(option) {
		return !hasWeight
	}
	if hasWeight && !isAcceptWeight(bytes.Trim(weight, " \t")) {
		return false
	}
	if sliceEqualASCII(media, "application/signed-exchange") {
		return sliceEqualASCII(option, "v=b3")
	}
	return (sliceEqualASCII(typ, "video") || sliceEqualASCII(typ, "audio")) &&
		httpHasPrefixFold(option, "codecs=") && isAcceptCodecs(option[len("codecs="):])
}

func isAcceptName(name []byte) bool {
	if len(name) == 0 || len(name) > 127 {
		return false
	}
	for i, c := range name {
		if isASCIIAlphaByte(c) || ('0' <= c && c <= '9') {
			continue
		}
		if i == 0 || (c != '.' && c != '+' && c != '-' && c != '_') {
			return false
		}
	}
	return true
}

func isAcceptCodecs(value []byte) bool {
	if len(value) < 2 || (value[0] != '\'' && value[0] != '"') {
		return isAcceptName(value)
	}
	if value[len(value)-1] != value[0] {
		return false
	}
	value = value[1 : len(value)-1]
	for {
		codec, rest, more := bytes.Cut(value, []byte(","))
		if !isAcceptName(bytes.Trim(codec, " \t")) {
			return false
		}
		if !more {
			return true
		}
		value = rest
	}
}

// RFC 9110 section 12.4.2 permits up to three fractional digits in [0, 1].
func isAcceptWeight(param []byte) bool {
	if !httpHasPrefixFold(param, "q=") {
		return false
	}
	v := param[2:]
	if len(v) == 0 || len(v) > 5 || (v[0] != '0' && v[0] != '1') {
		return false
	}
	if len(v) == 1 {
		return true
	}
	if v[1] != '.' {
		return false
	}
	for _, c := range v[2:] {
		if c < '0' || c > '9' || (v[0] == '1' && c != '0') {
			return false
		}
	}
	return true
}
