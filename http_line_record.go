//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// A data interpretation is limited to a complete, ordinary application
// field. A header, filename or actual file body cannot claim this role.
func verifiedLineRecord(raw []byte, f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch) bool {
	st := &sc.Stats
	if len(raw) > 3*maxProofBytes || len(raw) < 6 || (f.loc != LocBody && f.loc != LocQuery) || m.literal ||
		!wholeHTTPArgument(raw, f, m, st) || st.HasFences || st.BidiMarkHits != 0 || st.NullBytes != 0 || !st.ValidUTF8 ||
		reservedHTTPKey([]byte(f.name)) || linkRole([]byte(f.name)) || routingKey([]byte(f.name)) || identityTarget(argumentMember([]byte(f.name))) {
		return false
	}
	var dst [3 * maxProofBytes]byte
	b := raw
	var ok bool
	if f.loc == LocQuery || m.container == httpForm {
		b, ok = singlePercentDecodeUTF8(raw, true, dst[:0])
		if !ok {
			return false
		}
	} else if m.container == httpJSON && st.Backslashes != 0 {
		b, ok = decodeJSONField(raw, dst[:0], true)
		if !ok {
			return false
		}
	}
	return len(b) <= maxProofBytes && (plainFileRecord(b) || plainCSV(b))
}
