package secvec

import "github.com/yaklang/minirehs/ragel"

// Prefix selection and strict object validation have different contracts.
// The prefix consumer keeps the first spelling of each exact key, including
// non-string values, even when a later member is unfinished.
var tokenHeaderFields = compileWireForms("alg", "kid", "jku", "x5u")

type tokenHeader struct {
	data   []byte
	fields [4]ragel.JSONSelectedField
}

func selectTokenHeader(data []byte) (h tokenHeader) {
	r := tokenHeaderFields.SelectJSONPrefix()
	r.Feed(data, true, h.fields[:])
	h.data = data
	return h
}

func (h *tokenHeader) value(i int, dst []byte) ([]byte, bool, bool) {
	f := h.fields[i]
	if !f.String {
		return nil, f.Present, f.Present
	}
	raw := h.data[f.Start:f.End]
	if !f.Escaped || len(raw) > len(dst) {
		return raw, true, false
	}
	out, _, _ := byteStringPlan.Decode(dst[:0:len(dst)], raw, nil)
	return out, true, false
}
