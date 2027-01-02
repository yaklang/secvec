package fielddecision

// ScalarKind identifies a proven lexical domain. It says nothing about
// whether a field is safe in its application context.
type ScalarKind uint8

const (
	ScalarHex ScalarKind = iota
	ScalarIdentifier
	ScalarNumber
	ScalarDotted
	ScalarTime
)

const DecimalLimit = 24

// ScalarFacts only contains properties of one exact spelling.
// WholeWord includes correct boundaries. Rejected covers any trigger
// requiring evaluation outside the identifier production.
type ScalarFacts struct {
	Width                          int
	Integer, Hex, LettersAF, UUID  bool
	LeadingDash, Carrier           bool
	WholeWord, HasLetter, Rejected bool
}

func Scalar(f ScalarFacts) (ScalarKind, bool) {
	n := f.Width
	switch {
	case n <= 0:
		return 0, false
	case n <= DecimalLimit && f.Integer:
		return ScalarNumber, true
	case n == 36 && f.UUID:
		return ScalarHex, true
	case (n == 32 || n == 40 || n == 64) && f.Hex && !f.LettersAF:
		return ScalarHex, true
	case n <= 23 && !f.LeadingDash && (n < 8 || !f.Carrier) && f.WholeWord && f.HasLetter && !f.Rejected:
		return ScalarIdentifier, true
	}
	return 0, false
}
