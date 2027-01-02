//go:build minirehs_regions

package secvec

// A quoted list can contain several escaped item boundaries that the
// historical normalizer also counts as path evasion. The request still
// retains this observation in Signals. Resolve it only if the list is
// retained, unique and accounts for the entire cue count before top-K.
func (w *HTTPRegionWorkspace) isolatedLabelList(report *HTTPRegionReport, hit bool) bool {
	c := &w.context
	if c.readHit || c.cues > 1 || c.telemetry.active {
		return false
	}
	var found bool
	for j := range report.Fields {
		f := &report.Fields[j]
		if f.Identifier {
			continue
		}
		v := &f.Vector
		if !w.views.fields[f.Index].encodedLabels || f.Location == LocCookie {
			if f.Rank >= minHTTPValueRank || v[DimHTTPParamRisk] >= minHTTPValueRisk {
				return false
			}
			continue
		}
		if found || v[DimHTTPParamRepeated] != 0 || v[DimHTTPParamComplete] == 0 ||
			v[DimHTTPParamContainerConflict] != 0 || v[DimHTTPParamIncomplete] != 0 ||
			(v[DimHTTPParamRisk] >= minHTTPValueRisk) != (c.cues == 1) ||
			c.cues == 0 && hit {
			return false
		}
		found = true
	}
	return found
}

// A percent-decoded field can contain a quoted list of identifiers, or
// a localized record. The legacy normalization also folds some separators
// and Unicode escapes inside these strings. Verify the original field
// layer independently, before those lossy substitutions. Never materialize
// the list or accept an explanation based only on escape counts.
const (
	labelStart = iota
	listStart
	listSlash
	listQuote
	listItem
	listEndSlash
	listEndQuote
	listSeparator
	listClose
	listDone
	recordStart
	recordOpenKey
	recordKey
	recordEndKey
	recordColon
	recordOpenValue
	recordFirst
	recordText
	recordPunctuation
	recordEscape
	recordSeparator
	recordClose
	recordDone
	labelInvalid
)

const (
	labelPhase = iota
	labelEnd
	labelCount
	labelEscapes
	labelSpaces
	labelKeys
)
