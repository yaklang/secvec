package secvec

import (
	"github.com/yaklang/minirehs/ragel"
)

// Admit a possible path, key and encoded value. Punctuation shared
// between different tracks is never evidence for the binding.
func bindingShape(st *ragel.StreamStats) bool {
	if st.URLEncBytes == 0 || st.HasFences || st.NullBytes != 0 {
		return false
	}
	check := func(t ragel.TrackTrimStats, mask uint64) bool {
		const pair = 1<<'/' | 1<<'.' | 1<<'?' | 1<<'='
		return (t.FirstByte == '/' || t.FirstByte|0x20 == 'h' && mask&(1<<':') != 0) && mask&pair == pair && mask&(1<<' '|1<<'\r'|1<<'\n'|1<<'#'|1<<'&') == 0
	}
	return check(st.RawTrim, st.RawByteMask[0]) || st.HasDecoded && check(st.NormTrim, st.NormByteMask[0])
}
