package fielddecision

// The low word is the field grammar's stable output layout. Wire,
// normalized and interior spellings have independent facts.
const (
	CookieAnalytics uint16 = 1 << iota
	CookieFBDot
	CookieQuotedHex
	CookieHexParts
	CookieKeyHex
	CookiePadded
	CookieSensor
	CookieNumericMap
	CookieLabelDollar
	CookieDelimited
	CookieContainsKey
	CookieTransferPrefix
	CookieExcludedHead
	CookieObjectHead
	CookieExcludedPosition
	CookieComplete
)

// CookieShape is a preselection result. Later field and message policy
// still determines whether the field is eligible for sparse admission.
type CookieShape uint8

const (
	CookieUncommitted CookieShape = iota
	CookieOther
	CookieIdentifier
	CookieMap
)

func CookieAdmission(n int, flags uint16) CookieShape {
	if flags&CookieComplete == 0 {
		return CookieUncommitted
	}
	if flags&CookieObjectHead != 0 {
		if n >= 8 && n <= 4096 && flags&(CookieNumericMap|CookieContainsKey) == CookieNumericMap {
			return CookieMap
		}
		return CookieOther
	}
	if n >= 6 && n <= 256 && ((n <= 128 && (flags&CookieQuotedHex != 0 || n >= 8 && flags&CookieAnalytics != 0 || n >= 10 && flags&CookieFBDot != 0)) ||
		n >= 8 && flags&CookieHexParts != 0 || n >= 36 && flags&(CookieKeyHex|CookieTransferPrefix) == CookieKeyHex) {
		return CookieIdentifier
	}
	return CookieOther
}

type CookieToken struct {
	Length                                               int
	Forms                                                uint16
	ValidAlphabet, Pipe, Padding, Separator, AllowSensor bool
}

func (v CookieToken) Accept() bool {
	if !v.ValidAlphabet || v.Length < 16 || v.Forms&CookieComplete == 0 {
		return false
	}
	if !v.Pipe && v.Forms&CookieExcludedHead == 0 && (v.Length < 263 || v.Forms&CookieExcludedPosition == 0) &&
		(!v.Padding || v.Forms&CookiePadded != 0) {
		return true
	}
	return v.AllowSensor && v.Length >= 36 && v.Length <= 2048 && v.Separator && v.Forms&CookieSensor != 0
}
