package secvec

import "github.com/yaklang/minirehs/ragel"

// CandidateReadings removes only decoders refuted by a complete source
// alphabet. The percent view is also a prerequisite for Base64 length
// and completeness checks, even when no percent escape is present.
func CandidateReadings(layout ragel.LayoutFacts, width int) ragel.FieldSet {
	if !layout.Complete || layout.Marked || width < 0 {
		return ragel.AllFieldEncodings
	}
	f := segmentFlags(layout.Flags)
	var keep ragel.FieldSet
	if f&segmentEscape != 0 {
		keep |= 1 << ragel.FieldJSONString
	}
	if f&segmentReference != 0 {
		keep |= 1 << ragel.FieldHTMLReferences
	}
	if f&segmentOtherComponent == 0 && f&segmentPercent != 0 {
		keep |= 1<<ragel.FieldPercent | 1<<ragel.FieldDoublePercent
		if f&segmentPlus != 0 {
			keep |= 1 << ragel.FieldForm
		}
	}
	if f&segmentOtherBase64 == 0 && width >= 8 {
		keep |= 1<<ragel.FieldPercentBase64 | 1<<ragel.FieldPercent
	}
	return keep
}

// BoundReadingOptions keeps the identity profile available to the
// ranker independently of whether an alternative view is eligible.
func BoundReadingOptions(o ragel.SyntaxOptions, allowed ragel.FieldSet) ragel.SyntaxOptions {
	o.FieldAlternatives &= allowed
	o.FieldProfile = true
	o.FieldGrams = o.FieldGrams && o.FieldAlternatives != 0
	return o
}
