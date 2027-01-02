//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// The two alphabets and length bounds are part of the item grammar.
// A final separator is optional, an empty interior item is not.
const tagPair = `[a-zA-Z][a-zA-Z0-9_.-]{1,31}:[a-zA-Z0-9_][a-zA-Z0-9_./:-]{0,127}`

var tagStart = fieldplan.CompileWireForms(`(?s:.{0,34})(?:%3[aA]|:)`)

var (
	cookieRecordText = vecplan.CompileAdmissionText(vecplan.AdmissionRecord, nil)
	cookieWordsOnly  = vecplan.PlainWords()
	displayText      = vecplan.CompileAdmissionText(vecplan.AdmissionLabel, nil)
	tagText          = vecplan.CompileAdmissionText(vecplan.AdmissionLabel, fieldplan.CompileWireForms(tagPair+"(?:,"+tagPair+")+,?"))
)

var recordLabel = ragel.Base64Label{TrimPadding: true}

var clientBrandList = plans.ClientBrands()
