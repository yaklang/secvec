package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/plans/cookie"
	"github.com/yaklang/secvec/vecplan"
)

const (
	cookieObjectMarker byte = 1 << iota
	cookieObjectSpace
	cookieObjectKnown
)

type cookieLeadFacts uint16

// transferExcluded is valid only on the exact, complete wire spelling.
// Assignment bodies may start at a different offset. A percent transfer
// has its own decoder and cannot be ruled out by the raw quartet.
func (f cookieLeadFacts) transferExcluded(n int, m *[4]uint64) bool {
	return f&cookieplan.HeadKnown != 0 && m != nil && m[0]&(1<<'='|1<<'%') == 0 &&
		(n < 8 || n > 384 || ((n&1 != 0 || f&cookieplan.HexOctet == 0) && (n > 344 || n%4 == 1 || f&cookieplan.Quartet == 0)))
}

func (m *httpFieldMeta) commitCookieForms(flags uint64) {
	m.wireForm = formChecked | uint16(flags)
	m.cookieHead = cookieLeadFacts(flags >> 16)
}

// The sparse value consumer and subsequent role selection have
// distinct admission budgets. Do not make a wide spelling visible to
// the first consumer merely because the second one requested it.
func (m *httpFieldMeta) rememberCookieRole(e ragel.ListFormEvidence) {
	m.cookieRoleFlags = 0
	if e.Known {
		m.cookieRoleFlags = uint32(e.Flags) | uint32(formChecked)
	}
}

func (m *httpFieldMeta) selectCookieRole() {
	if m.cookieRoleFlags != 0 && (m.wireForm == 0 || m.cookieHead&cookieplan.HeadKnown == 0 && m.cookieProjection != 0) {
		m.commitCookieForms(uint64(m.cookieRoleFlags))
	}
}

func extractCookiePairs(raw, reqBase []byte, reqStr string, pb *httpParamBatch, limit int) (int, bool) {
	var names ragel.ListNames
	return projectCookiePairs(raw, reqBase, reqStr, pb, limit, &names)
}

func projectCookiePairs(raw, reqBase []byte, reqStr string, pb *httpParamBatch, limit int, names *ragel.ListNames) (count int, orphanHdrInject bool) {
	cur := pb.cookieGrammar().Read(raw)
	return consumeCookiePairs(raw, reqBase, reqStr, pb, limit, names, &cur)
}

func (pb *httpParamBatch) cookieGrammar() *ragel.ListProgram {
	if pb.regions != nil {
		return cookieplan.RankedFields(pb.regions.screen)
	}
	return cookieplan.Fields()
}

func consumeCookiePairs(raw, reqBase []byte, reqStr string, pb *httpParamBatch, limit int, names *ragel.ListNames, cur *ragel.ListCursor) (count int, orphanHdrInject bool) {
	screen := pb.regions != nil && pb.regions.screen
	base, mapped := requestOffset(reqBase, raw)
	if ragel.WorkEnabled && !mapped && pb.regions != nil && pb.regions.work != nil {
		pb.regions.work.add("unmapped-container", LocCookie, len(raw))
	}
	projections := &pb.listProjection
	components := plans.CookieText()
	if pb.regions != nil {
		components = plans.RankedCookieText()
	}
	if err := cur.Project(components, base, projections, nil); err != nil {
		pb.stats.mark(HTTPFieldDecodeLimit)
		return 0, false
	}
	if pb.regions == nil {
		if err := pb.pool.bindList(projections); err != nil {
			pb.stats.mark(HTTPFieldDecodeLimit)
			pb.pool.unavailable = true
			return 0, false
		}
	} else if pb.regions.valueDetails != nil {
		if err := pb.regions.valueDetails.subscribeList(projections); err != nil {
			pb.stats.mark(HTTPFieldDecodeLimit)
			return 0, false
		}
	}
	if k := pb.keyPlan; k != nil {
		if err := projections.SubscribeValueKeys(vecplan.LexicalKeyPlan(), len(raw), k.sequenceFor(len(raw))); err != nil {
			pb.stats.mark(HTTPFieldDecodeLimit)
			pb.pool.unavailable = true
			return 0, false
		}
	}
	var item ragel.ListEvent
	for cur.Next(&item, names, pb.regions == nil && pb.cookies >= limit) {
		key, val := projections.Fields()
		keyForm, valueForm := cur.MemberForms()
		pb.stats.CookieText.Add(key)
		pb.stats.CookieText.Add(val)
		pair := raw[item.Start:item.End]
		if item.Equal <= item.Start {
			if item.BarePrefix && len(pair) >= 8 {
				orphanHdrInject = true
			}
			pb.stats.CookieFragments++
			if screen {
				pb.current.rememberCookieRole(valueForm)
				pb.current.cookieFragment = true
				pb.current.terminalCommand = cookieFragmentPlan(&item) == fielddecision.OperandPresent
				pb.addWholeValue(LocCookie, "_raw", reqSliceString(reqBase, reqStr, pair), pair)
				pb.current.cookieRoleFlags = 0
				pb.current.cookieFragment = false
				pb.current.terminalCommand = false
				count++
			}
			continue
		}
		if item.Duplicate {
			pb.stats.CookieDuplicates++
		}
		if item.DuplicateUnknown {
			pb.stats.CookieNamesIncomplete = true
		}
		if item.BadName || item.Unbalanced {
			pb.stats.CookieAnomalies++
		}
		count++
		k, value := raw[item.Start:item.Equal], raw[item.Equal+1:item.End]
		embed := value
		if item.NameMatch {
			embed = pair
		}
		if pb.regions == nil {
			if !item.NameMatch && len(value) != 0 && item.ExtraKnown && item.ExtraForms == 1 {
				pb.stats.FilteredCookies++
				continue
			}
			over := pb.cookies >= limit+40
			pb.cookies++
			if over {
				// The selector has already seen both physical spellings. Include
				// the name only when the model selected the whole assignment.
				keep := vecplan.KeepOverflow(&val.Raw) || item.NameMatch && vecplan.KeepOverflow(&key.Raw)
				if pb.reserveCandidate(LocCookie, max(len(k)+len(value), len(embed)), keep) {
					pb.addOverflow(LocCookie, reqSliceString(reqBase, reqStr, k), reqSliceString(reqBase, reqStr, value), embed)
					pb.valueKeys(val, base+item.Equal+1, base+item.End, true)
					pb.commitListColumn(len(pb.overflow)-1, base, &item, true)
					pb.current.formPlus = false
				}
				continue
			}
		}
		if item.NameMatch {
			pb.current.component = httpPair
			pb.current.cookieName = cookieplan.KeyFacts(&item)
		}
		if v := &item.Value; !item.NameMatch && v.Known && pb.views != nil {
			if len(value) >= 5 && int(pb.cookieProjections) < len(pb.views.cookieMask) {
				pb.views.cookieMask[pb.cookieProjections] = v.Mask
				pb.cookieProjections++
				pb.current.cookieProjection = pb.cookieProjections
			}
			// The alphabet slots are bounded. The flags are inline and keep
			// their own validity even on fields beyond the last slot.
			if screen && v.FormsKnown {
				pb.current.commitCookieForms(v.Forms)
				if pb.current.cookieProjection != 0 && item.ExtraKnown {
					pb.current.cookieObject = cookieObjectKnown | byte(item.ExtraForms)
				}
			}
		}
		pb.current.eventCandidate = item.AssignmentDepth == 1
		pb.current.boundEvent = item.AssignmentDepth == 2
		name := reqSliceString(reqBase, reqStr, k)
		// The identifier and the value share the complete, case-sensitive
		// wire name. Never project it onto a fragment or the following pair.
		if item.NameKnown {
			pb.current.nameBinding = bindingReady
			if item.NameClasses != 0 {
				pb.current.nameBinding = bindingClass(len(k), item.NameClasses)
			}
			pb.current.nameUses = keyUses(item.NameForms)
			if item.SketchKnown {
				pb.current.keyFacts = committedKey(len(k), item.NameClasses, item.NameForms, item.NameSketch)
			}
		}
		pb.current.rememberCookieRole(valueForm)
		pb.current.protocolID = item.ValueID
		ordinal := len(pb.slots)
		pb.addBytes(LocCookie, name, reqSliceString(reqBase, reqStr, value), embed)
		pb.valueKeys(val, base+item.Equal+1, base+item.End, false)
		if pb.regions == nil {
			pb.commitListColumn(ordinal, base, &item, false)
		} else if !item.NameMatch {
			pb.saveField(ordinal, base+item.Equal+1, val)
		}
		pb.current.cookieRoleFlags = 0
		pb.current.protocolID = 0
		pb.current.cookieProjection = 0
		pb.current.cookieObject = 0
		pb.current.wireForm = 0
		pb.current.cookieHead = 0
		pb.current.eventCandidate = false
		pb.current.boundEvent = false
		pb.current.component = httpValueOnly
		if screen && !item.NameMatch && httpNameShape(item.NameShape).identifier(len(k)) {
			pb.current.cookieName = cookieplan.KeyFacts(&item)
			pb.current.rememberCookieRole(keyForm)
			pb.addIdentifier(LocCookie, name)
			pb.current.cookieRoleFlags = 0
		}
		pb.current.cookieName = 0
		pb.current.nameBinding, pb.current.nameUses = 0, 0
		pb.current.keyFacts = httpKeyFacts{}
	}
	pb.stats.CookieText.Charge(projections.Stats())
	return count, orphanHdrInject
}

// wireForm is local to one field in one message. A header and a cookie
// cannot share a field. Never use this memo for a transformed track.
const formChecked = cookieplan.FormComplete

func (stats *HTTPScanStats) consumeSetCookie(f ragel.ParameterFacts) {
	stats.SetCookieFields++
	stats.SetCookieAttributes += f.Attributes
	stats.SetCookieAnomalies += f.Malformed
	stats.SetCookieDuplicateAttributes += f.Duplicates
}
