package secvec

import (
	"github.com/yaklang/minirehs/ragel"
)

func qualifiedName(w []byte) bool {
	return ragel.InspectAddress(w)&ragel.AddressQualified != 0
}

var probeKindClassifier = func() *ragel.ASCIIClassifier {
	c, err := ragel.CompileASCIIClassifier([]string{
		`(?i:oast|dnslog|oob|interactsh)`,
		`(?i:(?:oast|dnslog|oob|interactsh)[0-9]+)`,
	}, 256)
	if err != nil {
		panic(err)
	}
	return c
}()

func probeName(host []byte) bool {
	if len(host) < 9 || !qualifiedName(host) {
		return false
	}
	first, tail, _ := takeOperand(host, '.')
	marker, suffix, more := takeOperand(tail, '.')
	if !more {
		return false
	}
	if probeKindClassifier.Classify(marker)&1 != 0 && findByte(suffix, '.') > 0 {
		return true
	}
	return probeKindClassifier.Classify(first)&2 != 0
}
