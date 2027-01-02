package plans

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/vecplan"
)

// Match complete header values, including their permitted alphabets.
// Parentheses in the product grammar are not recursive. The second
// output in each classifier is a veto, even on a valid first output.
const (
	productText = `[-A-Za-z0-9 +./_]`
	commentText = `[-A-Za-z0-9 +,./:;_]`
	commentForm = `\(` + commentText + `*\)`
	hintText    = `[-A-Za-z0-9 +(),./:;=?_]`
)

var productForms = fieldplan.CompileWireForms(
	`Mozilla/5\.0 `+commentForm+`(?:`+productText+`|`+commentForm+`)*`,
	`.*(?:[;,][;,]|\.\.|//|--|(?i:compatible)).*`,
)
var hintForms = fieldplan.CompileWireForms(
	`"`+hintText+`*(?:"`+hintText+`*"`+hintText+`*)*"`,
	`.*(?:/.*/|\.\.|--).*`,
)

// A brand is 2..48 bytes and a version is 1..32 bytes. Internal dots
// are permitted. Consecutive dots or dashes and reserved names veto
// the form on the same spelling, including across chunk boundaries.
const clientBrand = `[a-zA-Z0-9][a-zA-Z0-9_.: -]{0,46}[a-zA-Z0-9_.:-];[0-9](?:[0-9.]{0,30}[0-9])?`

var clientBrandList = vecplan.CompileAdmissionText(vecplan.AdmissionBrand, fieldplan.CompileWireForms(clientBrand+`(?:\|`+clientBrand+`)*`))

// ProductForms and ClientHintForms are the immutable classifiers bound
// to the browser role. A second bit vetoes even a successful parse.
func ProductForms() *ragel.ASCIIClassifier    { return productForms }
func ClientHintForms() *ragel.ASCIIClassifier { return hintForms }
func ClientBrands() *ragel.TextPlan           { return clientBrandList }

// BrandList checks a standalone field in a single pass. On a framed
// input use ClientBrands with the committed field spelling.
func BrandList(value []byte) bool {
	if len(value) < 6 || len(value) > 512 {
		return false
	}
	r := clientBrandList.Start(nil)
	return r.Feed(value, true, nil) == 0 && r.Forms == 1 && r.Classes&(vecplan.TextPrototype|vecplan.TextRepeated) == 0
}

var shortHints = fieldplan.CompileWireForms(`""|[?][01]`)

// BrowserValue retains both the syntax and any veto. This is only
// spelling evidence. It does not grant a field a trusted role.
type BrowserValue struct {
	Mask  [4]uint64
	Forms uint64
	Width int
	Hint  bool
	short bool
}

func ReadBrowserValue(value []byte, hint bool) BrowserValue {
	p := productForms
	if hint {
		p = hintForms
		if len(value) == 2 {
			p = shortHints
		}
	}
	bits, mask := p.ClassifyWithMask(value)
	return BrowserValue{Mask: vecplan.FoldedMask(mask), Forms: bits, Hint: hint, Width: len(value), short: hint && len(value) == 2}
}

func (v BrowserValue) Accepted(allowShort bool) bool {
	if v.Forms != 1 {
		return false
	}
	if v.short {
		return allowShort
	}
	if v.Hint {
		return v.Width >= 4 && v.Width <= 256
	}
	return v.Width >= 24 && v.Width <= 384
}

const (
	mediaToken = `[a-zA-Z0-9]+(?:[.+-][a-zA-Z0-9]+)*`
	mediaRange = `(?:` + mediaToken + `/(?:` + mediaToken + `|\*)|\*/\*)`
	langRange  = `(?:[a-zA-Z]{1,8}(?:-[a-zA-Z0-9]{1,8})*|\*)`
	quality    = `(?: *; *[qQ]=(?:0(?:\.[0-9]{0,3})?|1(?:\.0{0,3})?))?`
)

var negotiationForms = vecplan.WithFilenameEndings(fieldplan.CompileWireForms(
	mediaRange+quality+`(?: *, *`+mediaRange+quality+`)*`,
	langRange+quality+`(?: *, *`+langRange+quality+`)*`,
	`(?:CON|PRN|AUX|(?:COM|LPT)[1-9])`,
))

// NegotiationValue is the strict, single-field media/language grammar.
// Header framing has its own more permissive AcceptColumn declaration.
type NegotiationValue struct {
	Mask     [4]uint64
	forms    uint64
	Measured bool
}

func ReadNegotiation(value []byte) NegotiationValue {
	if len(value) < 3 || len(value) > 384 {
		return NegotiationValue{}
	}
	r := negotiationForms.Start(nil)
	if r.Feed(value, true, nil) != 0 {
		return NegotiationValue{}
	}
	bits, mask := r.Forms, r.Mask
	if bits&4 != 0 || r.Classes&vecplan.TextFileSuffix != 0 && mask[0]&(1<<'.') != 0 {
		bits = 0
	}
	return NegotiationValue{Mask: vecplan.FoldedMask(mask), forms: bits, Measured: true}
}
func (v NegotiationValue) Matches(role string) bool {
	return v.Measured && (role == "accept" && v.forms&1 != 0 || role == "accept-language" && v.forms&2 != 0)
}
