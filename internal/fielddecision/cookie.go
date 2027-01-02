package fielddecision

// CookieForms describes one spelling. Grammar IDs and their packed
// representation belong to the declaration, not the decision.
type CookieForms struct {
	Complete, ObjectHead, NumericMap, ContainsKey                 bool
	QuotedHex, Analytics, FBDot, HexParts, KeyHex, TransferPrefix bool
	ExcludedHead, ExcludedPosition, Padded, Sensor                bool
}

// CookieShape is a preselection result. Later field and message policy
// still determines whether the field is eligible for sparse admission.
type CookieShape uint8

const (
	CookieUncommitted CookieShape = iota
	CookieOther
	CookieIdentifier
	CookieMap
)

func CookieAdmission(n int, f CookieForms) CookieShape {
	if !f.Complete {
		return CookieUncommitted
	}
	if f.ObjectHead {
		if n >= 8 && n <= 4096 && f.NumericMap && !f.ContainsKey {
			return CookieMap
		}
		return CookieOther
	}
	if n >= 6 && n <= 256 && ((n <= 128 && (f.QuotedHex || n >= 8 && f.Analytics || n >= 10 && f.FBDot)) ||
		n >= 8 && f.HexParts || n >= 36 && f.KeyHex && !f.TransferPrefix) {
		return CookieIdentifier
	}
	return CookieOther
}

type CookieToken struct {
	Length                                               int
	Forms                                                CookieForms
	ValidAlphabet, Pipe, Padding, Separator, AllowSensor bool
}

func (v CookieToken) Accept() bool {
	if !v.ValidAlphabet || v.Length < 16 || !v.Forms.Complete {
		return false
	}
	if !v.Pipe && !v.Forms.ExcludedHead && (v.Length < 263 || !v.Forms.ExcludedPosition) &&
		(!v.Padding || v.Forms.Padded) {
		return true
	}
	return v.AllowSensor && v.Length >= 36 && v.Length <= 2048 && v.Separator && v.Forms.Sensor
}
