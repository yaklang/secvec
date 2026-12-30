//go:build minirehs_regions

package secvec

// A filename can be an access target or a label for supplied content.
// Bind the two field roles first, independently of scan order. Neither
// field may lend the other punctuation or complete a partial expression.
type settingPair struct {
	name, body                int // one-based slot ordinals
	named, parsed             settingFormat
	layoutOnly, escapedAngles bool
}
type settingFormat uint8

func (p *settingPair) observe(index int) bool { return p.name == index+1 || p.body == index+1 }

func (w *HTTPRegionWorkspace) verifiedSettings(out *HTTPFilterResult, slot *httpValueSlot) bool {
	c := &w.context
	p := &c.settings
	if p.named == 0 || p.parsed != p.named || !out.Alert || out.Review || out.Incomplete || out.PolicyViolation != 0 ||
		c.conflict || c.unresolvedConflict || c.readHit || c.flags != 0 || c.evidence.Kind != 0 || c.navigation.Kind != 0 ||
		c.directive.Kind != 0 || c.islandAlert.Source != "" || c.relationAlert.Source != "" || c.islandOverflow ||
		w.budget.unsupportedLine || w.values.hardAnomaly || w.values.blockPass && !p.layoutOnly ||
		slot.redirect || slot.obfuscated || slot.canary || slot.template || slot.sqlEvidence ||
		slot.tracks != (httpReviewTracks{}) || slot.reviewMayAlert() || slot.vector[DimValueMixed] != 0 ||
		slot.vector[DimPrimSensitivePath] < minHTTPValueRisk ||
		out.Regions.MaxDeselected >= minHTTPValueRank {
		return false
	}
	if !p.escapedAngles {
		return c.cues == 1
	}
	if c.cues != 2 {
		return false
	}
	for j, rank := range w.top.Finish() {
		field := &out.Regions.Fields[j]
		if field.Index+1 == p.body {
			s := &w.values.slots[rank.Slot]
			return field.Vector[DimHTTPParamRisk] >= minHTTPValueRisk && field.Vector[DimHTTPParamRepeated] == 0 &&
				field.Vector[DimHTTPParamIncomplete] == 0 && field.Vector[DimHTTPParamContainerConflict] == 0 &&
				field.Vector[DimHTTPParamComplete] != 0 && s.vector[Dim2xEvasionPackerObfusc] == .92 &&
				s.tracks == (httpReviewTracks{}) && !s.reviewMayAlert() && !s.sqlEvidence && s.vector[DimValueMixed] == 0
		}
	}
	return false
}
