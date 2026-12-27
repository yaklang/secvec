package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
)

const (
	cookieObjectMarker byte = 1 << iota
	cookieObjectSpace
	cookieObjectKnown
)

// transferExcluded is valid only on the exact, complete wire spelling.
// Assignment bodies may start at a different offset. A percent transfer
// has its own decoder and cannot be ruled out by the raw quartet.
func (f cookieLeadFacts) transferExcluded(n int, m *[4]uint64) bool {
	return f&cookieHeadKnown != 0 && m != nil && m[0]&(1<<'='|1<<'%') == 0 &&
		(n < 8 || n > 384 || ((n&1 != 0 || f&cookieHexOctet == 0) && (n > 344 || n%4 == 1 || f&cookieQuartet == 0)))
}

func (m *httpFieldMeta) commitCookieForms(flags uint64) {
	m.wireForm = formChecked | uint16(flags)
	m.cookieHead = cookieLeadFacts(flags >> 16)
}

func extractCookiePairs(raw, reqBase []byte, reqStr string, pb *httpParamBatch, limit int) (int, bool) {
	var names ragel.CookieNames
	return projectCookiePairs(raw, reqBase, reqStr, pb, limit, &names)
}

func projectCookiePairs(raw, reqBase []byte, reqStr string, pb *httpParamBatch, limit int, names *ragel.CookieNames) (count int, orphanHdrInject bool) {
	cur := pb.cookieGrammar().Read(raw)
	return consumeCookiePairs(raw, reqBase, reqStr, pb, limit, names, &cur)
}

func (pb *httpParamBatch) cookieGrammar() *ragel.CookieGrammar {
	if pb.regions != nil && pb.regions.screen {
		return screenCookieFields
	}
	return cookieFields
}

func consumeCookiePairs(raw, reqBase []byte, reqStr string, pb *httpParamBatch, limit int, names *ragel.CookieNames, cur *ragel.CookieBatch) (count int, orphanHdrInject bool) {
	screen := pb.regions != nil && pb.regions.screen
	var item ragel.CookieEvent
	for cur.Next(&item, names, pb.regions == nil && pb.cookies >= limit) {
		pair := raw[item.Start:item.End]
		if item.Equal <= item.Start {
			if item.OrphanHeader && len(pair) >= 8 {
				orphanHdrInject = true
			}
			pb.stats.CookieFragments++
			if screen {
				pb.current.cookieFragment = true
				decision := fielddecision.DecideCookieFragment(fielddecision.CookieFragment{
					Start: item.Start, End: item.End, Equal: item.Equal, First: item.First,
					Terminal: item.Has(cookieTerminal), Simple: item.Has(cookieSimple),
					Delay: item.Has(cookieDelay), Joined: item.Has(cookieJoined),
					CompoundCue: item.Has(cookieCompoundCue),
				})
				pb.current.terminalCommand = decision == fielddecision.FragmentPresent
				if decision == fielddecision.FragmentNeedsCompound {
					span := item.FragmentSpan
					plan := fielddecision.ResolveCookieOperands(fielddecision.CookieOperands{
						Width: item.End - item.Start, Staged: item.Has(cookieStaged), Redirect: item.Has(cookieRedirect),
						Launch:  fielddecision.CookieLaunchPossible(item.Has(cookieLaunch), item.PrefixExcluded, item.Has(cookieDynamicHead)),
						Joined:  item.Has(cookieJoined) || item.Has(cookiePrefixedJoin),
						Wrapper: item.Has(cookieWrapper), Ping: item.Has(cookiePing), Transfer: item.Has(cookieTransfer),
					}, fielddecision.CookieOperandDetail{
						Named: item.Has(cookieJoinName), Balanced: item.Has(cookieJoinBalanced), Inert: item.Has(cookieJoinInert),
						LeftWithinLimit: item.PrefixWithinLimit,
						Host:            item.Has(cookieHostComplete), HostLetter: item.Has(cookieHostLetter), IPv4: item.Has(cookieHostIPv4),
						Reference: item.Has(cookieReferenceComplete),
						Direct:    item.Has(cookieMakeBody),
						Start:     span.Start, End: span.End,
						Simple: span.Forms&operandSimple != 0, Staged: span.Forms&operandStage != 0, Launch: span.Forms&operandLaunch != 0,
					})
					plan = fielddecision.ResolveCookieEquality(plan,
						item.Has(cookieLinkUnknown), item.Has(cookieLinkEqual), item.Has(cookieLinkDifferent))
					// Other productions and wrapper spans retain their original reducer.
					pb.current.terminalCommand = plan == fielddecision.OperandPresent
					if plan == fielddecision.CheckLaunch || plan == fielddecision.CheckWrapper {
						operand := pair
						if plan == fielddecision.CheckWrapper {
							operand = pair[span.Start:span.End]
						}
						pb.current.terminalCommand = completeLaunchBytes(operand)
					}
				}
				pb.addBytes(LocCookie, "_raw", reqSliceString(reqBase, reqStr, pair), pair)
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
				if pb.reserveOverflow(LocCookie, len(k)+len(value), embed) {
					pb.addOverflow(LocCookie, reqSliceString(reqBase, reqStr, k), reqSliceString(reqBase, reqStr, value), embed)
					pb.current.formPlus = false
				}
				continue
			}
		}
		if item.NameMatch {
			pb.current.component = httpPair
			pb.current.cookieName = cookieKeyFacts(&item)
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
		}
		pb.addBytes(LocCookie, name, reqSliceString(reqBase, reqStr, value), embed)
		pb.current.cookieProjection = 0
		pb.current.cookieObject = 0
		pb.current.wireForm = 0
		pb.current.cookieHead = 0
		pb.current.eventCandidate = false
		pb.current.boundEvent = false
		pb.current.component = httpValueOnly
		if screen && !item.NameMatch && httpNameShape(item.NameShape).identifier(len(k)) {
			pb.current.cookieName = cookieKeyFacts(&item)
			pb.addIdentifier(LocCookie, name)
		}
		pb.current.cookieName = 0
		pb.current.nameBinding, pb.current.nameUses = 0, 0
	}
	return count, orphanHdrInject
}

// wireForm is local to one field in one message. A header and a cookie
// cannot share a field. Never use this memo for a transformed track.
const formChecked = fielddecision.CookieComplete

func (stats *HTTPScanStats) consumeSetCookie(f ragel.SetCookieFacts) {
	stats.SetCookieFields++
	stats.SetCookieAttributes += f.Attributes
	stats.SetCookieAnomalies += f.Malformed
	stats.SetCookieDuplicateAttributes += f.Duplicates
}
