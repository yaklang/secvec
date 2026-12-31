package vecplan

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// JSON metadata declarations are shared by ordinary and embedded records.
const (
	JSONTypeKey uint8 = 1 << iota
	JSONContextKey
	JSONKeyRepeated
)
const (
	simpleLabel = "[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
	dnsName     = "(" + simpleLabel + "[.])+[A-Za-z]{2,63}"
)

func compileMetadata(patterns ...string) *ragel.ASCIIClassifier {
	c, err := ragel.CompileASCIIClassifier(patterns, 1024)
	if err != nil {
		panic(err)
	}
	return c
}

var (
	metadataKeys   = compileMetadata("@type", "@context")
	metadataValues = compileMetadata("[A-Za-z][A-Za-z0-9_-]{1,62}", "true|false|null",
		"http://"+dnsName, "https://"+dnsName, "http://"+dnsName+"/", "https://"+dnsName+"/")
	metadataDomain = compileMetadata(dnsName)
)

const JSONRoleMask = fieldplan.FormMetadataType | fieldplan.FormMetadataContext

func JSONKeyRole(f ragel.SpellingFacts) uint8 {
	if !f.Present {
		return 0
	}
	return uint8((f.Forms & JSONRoleMask) / fieldplan.FormMetadataType)
}

var metadataSpelling = func() *ragel.SpellingPlan {
	p, err := ragel.CompileSpelling("", nil)
	if err != nil {
		panic(err)
	}
	p, err = p.WithAdditionalForms(metadataValues)
	if err != nil {
		panic(err)
	}
	return p
}()

func MetadataSpelling() *ragel.SpellingPlan { return metadataSpelling }

func JSONMetadataKeys() *ragel.ASCIIClassifier   { return metadataKeys }
func JSONMetadataValues() *ragel.ASCIIClassifier { return metadataValues }
func SimpleDomain(b []byte) bool                 { return len(b) <= 253 && metadataDomain.Classify(b) != 0 }

// JSONValueForms records type syntax and the enclosing context URL
// separately. Length checks apply to the domain alone, in wire bytes.
type JSONValueForms uint64

func (f JSONValueForms) Type() bool { return f&3 == 1 }
func (f JSONValueForms) Context(n int) bool {
	return n >= 10 && (f&4 != 0 && n <= 253+7 || f&(8|16) != 0 && n <= 253+8 || f&32 != 0 && n <= 253+9)
}
func JSONContext(b []byte) bool {
	return len(b) <= 262 && JSONValueForms(metadataValues.Classify(b)).Context(len(b))
}
func JSONType(name string) bool {
	return len(name) <= 63 && JSONValueForms(metadataValues.ClassifyString(name)).Type()
}

// JSONSpelling declares aliases without changing the member's canonical identity.
func JSONSpelling() *ragel.JSONSpellingSpec {
	return &ragel.JSONSpellingSpec{
		ChangedOnly: true, Exact: []string{"@type", "$type", "__proto__"},
		Map: func(u uint16) ragel.JSONMapping {
			b, c := ragel.ComparisonSymbol(rune(u))
			v := byte(u)
			var alternate byte
			if u < 128 || u >= 256 && ((v >= 0x20 && v <= 0x7e) || v == '\t' || v == '\n' || v == '\r') {
				alternate = v
			}
			return ragel.JSONMapping{Byte: b, Tags: byte(c), Alternate: alternate}
		},
	}
}

// MixedJSONName is a bounded, optional second spelling. It is never
// the field identity used for equality or ownership.
func MixedJSONName(f ragel.JSONString, s *ragel.JSONSpelling) []byte {
	if s == nil || f.Simple || f.RawNonASCII || f.Surrogate || s.Tags != byte(ragel.SpellingLatin|ragel.SpellingOther) {
		return nil
	}
	if b := s.Bytes(); len(b) <= ragel.ShortSpellingBytes {
		return b
	}
	return nil
}

func CanonicalJSONName(raw, decoded []byte, escaped, surrogate bool) []byte {
	if !escaped {
		return raw
	}
	if len(raw) > 6*ragel.ShortSpellingBytes || surrogate {
		return nil
	}
	return decoded
}

// JSONTextFacts contains the information retained when a string ends.
// A consumed prefix prevents certification of the entire spelling.
type JSONTextFacts struct {
	Observed                     uint16
	LayoutEscapes                uint16
	LetterEscapes                int
	DotQuote, Escaped, Surrogate bool
	ScalarSize                   int
}

func ProjectJSONText(f ragel.JSONString, full, boundaries bool, decoded int, excluded bool) JSONTextFacts {
	v := JSONTextFacts{LayoutEscapes: f.LayoutEscapes, DotQuote: f.BeforeQuote, Escaped: f.Escaped, Surrogate: f.Surrogate, ScalarSize: -1, LetterEscapes: -1}
	if full && !f.Simple && !f.Surrogate && f.Status == 0 {
		v.ScalarSize = 0
		if f.Escaped && decoded == f.Bytes && decoded <= ragel.ShortSpellingBytes {
			v.ScalarSize = decoded
		}
	}
	if !excluded && !f.Simple && f.MatchedUnits == f.UnicodeUnits {
		v.LetterEscapes = f.UnicodeUnits
	}
	if f.Closed {
		v.Observed = f.Tags
		if !boundaries && !f.Escaped && full {
			v.Observed |= SegmentInspected
		}
	}
	return v
}
