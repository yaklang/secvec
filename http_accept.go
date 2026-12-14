package secvec

import "bytes"

// isAcceptNegotiation recognizes media ranges with optional weights, audio or
// video codec identifiers, and the signed-exchange version. The whole field
// must match. Commas in quoted codec lists belong to the same media range.
func isAcceptNegotiation(value []byte) bool {
	start := 0
	var quote byte
	for i, c := range value {
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case ',':
			if !isAcceptMediaRange(value[start:i]) {
				return false
			}
			start = i + 1
		}
	}
	return quote == 0 && isAcceptMediaRange(value[start:])
}

func isAcceptMediaRange(field []byte) bool {
	media, params, hasParams := bytes.Cut(field, []byte(";"))
	media = bytes.Trim(media, " \t")
	typ, sub, ok := bytes.Cut(media, []byte("/"))
	if !ok {
		return false
	}
	if !bytes.Equal(media, []byte("*/*")) {
		known := false
		for _, name := range [...]string{"image", "text", "application", "audio", "video", "font", "model", "message", "multipart", "haptics"} {
			if sliceEqualASCII(typ, name) {
				known = true
				break
			}
		}
		if !known || (!bytes.Equal(sub, []byte("*")) && !isAcceptName(sub)) {
			return false
		}
	}
	if !hasParams {
		return true
	}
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
