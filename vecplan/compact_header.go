package vecplan

import "github.com/yaklang/minirehs/ragel"

const (
	headEscape = 1 << iota
	headAlgorithm
	headNone
	headReference
	headRemote
	headKey
	headSpecial
)

func compactHeader() *ragel.RadixSeries {
	var keys []ragel.LiteralBit
	for i, set := range [][]string{
		{"\\"}, {"\"alg\""}, {"none"}, {"\"jku\"", "\"x5u\""}, {"http:", "https:"}, {"\"kid\""}, {"../", "/dev/null", "/proc/", "/etc/", "' union ", "\" union ", "|", ";"},
	} {
		for _, k := range set {
			keys = append(keys, ragel.LiteralBit{Bit: i, Text: k})
		}
	}
	dictionary, err := ragel.CompileLiteralMask(keys)
	if err != nil {
		panic(err)
	}
	p := &ragel.RadixSeries{Lead: "eyJ", Min: 8, Max: 512, Separator: '.', Classes: dictionary}
	for _, c := range []byte("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") {
		p.RejectBefore[c>>6] |= 1 << (c & 63)
	}
	p.Boundaries[0] = 1<<33 - 1
	for _, c := range []byte("\"'&,}];") {
		p.Boundaries[c>>6] |= 1 << (c & 63)
	}
	return p
}

// This projection only needs to know whether a compact record can
// change a coordinate. It does not consume or expose the opaque body.
// Escaped key names and ambiguous values still require semantic proof.
func pendingIdentity(h ragel.RadixSeriesFacts) bool {
	if !h.Valid || h.Decoded < 10 || h.Body < 4 {
		return false
	}
	m := h.Terms[0]
	return m&headEscape != 0 || m&headAlgorithm != 0 && (m&headNone != 0 || !h.Tail) || m&headReference != 0 && m&headRemote != 0 || m&headKey != 0 && m&headSpecial != 0
}
