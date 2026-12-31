package vecplan

import "github.com/yaklang/minirehs/ragel"

// Timing operands use an exact per-message identity domain. Keys are
// classes, not positions; names in values do not set presence bits.
const (
	timingVersion ragel.Role = 256 + iota
	timingDomain
	timingSession
	timingStart
	timingLength
	timingTag
	timingBeacon
	timingOpt
	timingClass
	timingNav
	timingLoad
)
const (
	timingQuote uint64 = 1 << iota
	timingAmp
	timingOne
	timingHex
	timingWord
)

func TimingOperands() (*ragel.OperandSummaryPlan, error) {
	d, err := ragel.CompileASCIIClassifier([]string{"quot", "amp", "1", "[0-9A-Fa-f]+", "[0-9a-zA-Z]+"}, 32)
	if err != nil {
		return nil, err
	}
	return ragel.CompileOperandSummary(ragel.OperandSummarySpec{
		Syntax: ragel.SyntaxOptions{Languages: ragel.SyntaxTokens},
		Name:   argName, Number: argNumber, Forms: d,
		Names: map[string]ragel.Role{
			"z": timingVersion, "dm": timingDomain, "si": timingSession, "ss": timingStart, "sl": timingLength,
			"tt": timingTag, "bcn": timingBeacon, "obo": timingOpt, "cl": timingClass, "nu": timingNav, "ld": timingLoad,
		},
	})
}

func sameTimingAtom(a, b ragel.OperandAtom) bool {
	return a.Role == b.Role && (a.Role < 256 || a.Reference != 0 && a.Reference == b.Reference)
}

func timingSource(text, wire []ragel.OperandAtom) bool {
	i := 0
	for _, a := range text {
		if i >= len(wire) {
			return false
		}
		if a.Role == '&' || a.Role == '"' {
			entity := timingAmp
			if a.Role == '"' {
				entity = timingQuote
			}
			if i+2 >= len(wire) || wire[i].Role != '&' || wire[i+1].Forms&entity == 0 || wire[i+2].Role != ';' {
				return false
			}
			i += 3
		} else {
			if !sameTimingAtom(a, wire[i]) {
				return false
			}
			i++
		}
	}
	return i == len(wire)
}

func timingHost(host []ragel.OperandAtom) bool {
	if len(host) < 3 || !host[len(host)-1].ASCIIName {
		return false
	}
	for i, t := range host {
		if i%2 == 0 {
			if t.Forms&timingWord == 0 {
				return false
			}
		} else if t.Role != '.' && t.Role != '-' {
			return false
		}
	}
	return host[len(host)-2].Role == '.'
}

func validTimingValue(key ragel.Role, v, host []ragel.OperandAtom) bool {
	n := len(v)
	if n == 0 {
		return false
	}
	switch key {
	case timingVersion:
		return n == 1 && v[0].Forms&timingOne != 0
	case timingDomain:
		if n != len(host) {
			return false
		}
		for i := range v {
			if !sameTimingAtom(v[i], host[i]) {
				return false
			}
		}
		return true
	case timingSession:
		if n != 9 {
			return false
		}
		for i, width := range [...]uint32{8, 4, 4, 4, 12} {
			a := v[2*i]
			if a.Forms&timingHex == 0 || a.End-a.Start != width || i > 0 && v[2*i-1].Role != '-' {
				return false
			}
		}
		return true
	case timingTag, timingStart, timingClass:
		return n == 1 && v[0].Forms&timingWord != 0 && v[0].End-v[0].Start <= 12
	case timingLength, timingNav, timingLoad, timingOpt:
		return n == 1 && v[0].Number && v[0].End-v[0].Start <= 10
	case timingBeacon:
		return n >= 6 && v[0].Role == '/' && v[1].Role == '/' && v[n-1].Role == '/' && timingHost(v[2:n-1])
	}
	return false
}

// TimingReport requires the observed original entity spellings, a matching
// origin, and a single complete counter set. All three operands must use the
// same OperandNames scope; a different message starts a new scope.
func TimingReport(value, wire, origin *ragel.OperandSummary) (bool, bool) {
	if !value.SharesNames(wire) || !value.SharesNames(origin) {
		return false, false
	}
	for _, s := range []*ragel.OperandSummary{value, wire, origin} {
		q := eventRelations(s)
		if !q.inside(s) || !q.compact(0, q.n) {
			return false, true
		}
	}
	v := value.Tokens[:value.Count]
	host := origin.Tokens[:origin.Count]
	if len(v) < 5 || v[0].Role != '"' || v[len(v)-1].Role != '"' || !timingHost(host) || !timingSource(v, wire.Tokens[:wire.Count]) {
		return false, true
	}
	const required = 1<<(timingBeacon-timingVersion+1) - 1
	var seen uint16
	for i := 1; i < len(v)-1; {
		key := v[i].Role
		if key < timingVersion || key > timingLoad || i+2 >= len(v)-1 || v[i+1].Role != '=' {
			return false, true
		}
		bit := uint16(1) << (key - timingVersion)
		if seen&bit != 0 {
			return false, true
		}
		seen |= bit
		i += 2
		first := i
		for i < len(v)-1 && v[i].Role != '&' {
			i++
		}
		if !validTimingValue(key, v[first:i], host) || i == len(v)-2 {
			return false, true
		}
		i++
	}
	return seen&required == required, true
}
