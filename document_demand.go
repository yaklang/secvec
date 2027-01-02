package secvec

import "github.com/yaklang/minirehs/ragel"

// A zero demand discharges the document consumer. An unresolved prefix
// or gap is distinct from an unconditional request for the full lexer.
// This layer only uses the selected track's committed summary.
type documentDemand uint16

const (
	docLex documentDemand = 1 << iota
	docGap
	docDelimited
	docRule
	docAction
	docBlock
	docKey
	docDate
	docTime
	docLevel
	docClock
)

func documentChars(x, set *[4]uint64) bool {
	return x[0]&set[0]|x[1]&set[1]|x[2]&set[2]|x[3]&set[3] != 0
}

func regexDemand(n int, trim *ragel.TrackTrimStats, mask, active *[4]uint64) documentDemand {
	const group = 1<<'(' | 1<<'?'
	if mask[1]&(1<<('\\'-64)) != 0 || mask[0]&group == group ||
		trim.FirstByte == '^' && trim.LastByte == '$' ||
		mask[1]&(1<<('['-64)) != 0 && documentChars(active, &classSyntax) ||
		uint(trim.FirstNonWS) >= uint(n) {
		return docLex
	}
	var need documentDemand
	first := asciiLowerLUT[trim.FirstByte]
	switch first {
	case '/':
		if documentChars(active, &slashSyntax) {
			return docLex
		}
		return 0
	case 'm':
		if documentChars(active, &slashSyntax) && mask[0]&(1<<'/') != 0 {
			need |= docDelimited
		}
	case 'r':
		if trim.LastByte == '}' && mask[0]&(1<<' ') != 0 {
			need |= docRule
		}
	case 's':
		if mask[0]&(1<<' ') != 0 {
			need |= docAction
		}
	}
	const block = 1<<'(' | 1<<';' | 1<<' '
	if trim.LastByte == ')' && mask[0]&block == block {
		need |= docBlock
	}
	const caret = 1 << ('^' - 64)
	if mask[0]&(1<<':') != 0 && (mask[0]&(1<<'/') != 0 || mask[1]&caret != 0 && mask[0]&(1<<'$') != 0) {
		if first == '#' || first == '-' {
			return docLex
		}
		switch first {
		case 'r', 'p', 'm', 't', 'n', 'i', 's', 'c', 'd', 'w':
			need |= docKey
		}
	}
	return need
}

func logDemand(n, spaces int, trim *ragel.TrackTrimStats, mask *[4]uint64, escapedSpace bool) documentDemand {
	if !logAdmissible(n, spaces, trim, mask) {
		return 0
	}
	escaped := escapedLogForm(n, mask)
	if mask[0]&(1<<'\n') != 0 || escaped && escapedSpace {
		return docLex
	}
	return singleLineLogDemand(n, spaces, trim, mask, escaped)
}
func logAdmissible(n, spaces int, trim *ragel.TrackTrimStats, mask *[4]uint64) bool {
	return n-spaces <= configLogByteLimit && trim.FirstByte != '<' && mask[1]&(1<<('`'-64)) == 0
}
func escapedLogForm(n int, mask *[4]uint64) bool {
	return mask[1]&(1<<('\\'-64)) != 0 && n <= configJSONByteLimit
}
func singleLineLogDemand(n, spaces int, trim *ragel.TrackTrimStats, mask *[4]uint64, escaped bool) documentDemand {
	var need documentDemand
	if spaces > configPendingSpace {
		need = docGap
	}
	if mask[0]&(1<<' '|1<<'=') == 0 && mask[1]&(1<<('['-64)) == 0 {
		return need
	}
	if uint(trim.FirstNonWS) >= uint(n) {
		return docLex
	}
	if n-trim.FirstNonWS < 24 {
		return need
	}
	if mask[1]&(1<<('['-64)) != 0 {
		const access = 1<<' ' | 1<<'-' | 1<<'/' | 1<<'"'
		if trim.FirstByte == '[' || mask[0]&access == access {
			return docLex
		}
	}
	first := asciiLowerLUT[trim.FirstByte]
	if escaped {
		switch first {
		case '1', '2', 't', 'l', 'j', 'f', 'm', 'a', 's', 'o', 'n', 'd':
			return docLex
		}
		return need
	}
	switch first {
	case '1', '2':
		const date = 1<<'-' | 1<<':'
		if mask[0]&date == date {
			need |= docDate
		}
	case 't':
		if mask[0]&(1<<'=') != 0 {
			need |= docTime
		}
	case 'l':
		if mask[0]&(1<<'=') != 0 {
			need |= docLevel
		}
	default:
		const clock = 1<<' ' | 1<<':'
		if mask[0]&clock == clock {
			need |= docClock
		}
	}
	return need
}
