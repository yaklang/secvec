//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/plans/cookie"
)

// Compile-time FieldRole assignments passed to RegionScanner.SetNextFieldRole.
// Role 0 (roleDefault) is reserved for standalone non-HTTP Program.ScanStream.
const (
	roleDefault ragel.FieldRole = iota
	roleIdentifier
	roleIdentifierBody
	rolePath
	roleHeaderUA
	roleHeaderAccept
	roleHeaderAcceptLang
	roleHeaderETag
	roleHeaderClientHint
	roleHeaderReferer
	roleHeaderStd
	roleHeaderStdFetch
	roleHeaderAuth
	roleHeaderCustom
	roleCookieVal
	roleCookiePair
	roleMultipartFilename
	roleQueryVal
	roleFormVal
	roleFormPair
	roleJSONVal
	roleOpaqueBody
)

func roleIsHeader(r ragel.FieldRole) bool {
	return r >= roleHeaderUA && r <= roleHeaderCustom
}

func roleIsCookie(r ragel.FieldRole) bool {
	return r == roleCookieVal || r == roleCookiePair
}

func roleIsQueryOrBody(r ragel.FieldRole) bool {
	return r == roleDefault || (r >= roleQueryVal && r <= roleOpaqueBody)
}

func roleIsURLCarrier(r ragel.FieldRole) bool {
	return r == roleDefault || r == roleQueryVal || r == roleFormVal || r == roleFormPair || r == roleJSONVal
}

func roleIsJSON(r ragel.FieldRole) bool {
	return r == roleDefault || r == roleJSONVal
}

func buildHTTPRoleSkipTable(subs *payloadSubIDs) [ragel.MaxFieldRoles]uint64 {
	var tbl [ragel.MaxFieldRoles]uint64
	docPair := (uint64(1) << subs.regexDef) | (uint64(1) << subs.configLog)
	nonPayload := docPair | (uint64(1) << subs.docCtx) | (uint64(1) << subs.shortShellTail)
	tbl[roleIdentifier] = nonPayload | (uint64(1) << subs.uriRedir) | (uint64(1) << subs.uriAuth)
	tbl[roleIdentifierBody] = nonPayload | (uint64(1) << subs.uriRedir) | (uint64(1) << subs.uriAuth)
	tbl[rolePath] = nonPayload
	tbl[roleMultipartFilename] = nonPayload | (uint64(1) << subs.uriRedir) | (uint64(1) << subs.uriAuth)
	return tbl
}

const (
	hdrSlotUnknown uint8 = iota
	hdrSlotUA
	hdrSlotAccept
	hdrSlotAcceptLang
	hdrSlotETag
	hdrSlotClientHint
	hdrSlotReferer
	hdrSlotAuth
	hdrSlotStdPlain
	hdrSlotStdHost
	hdrSlotStdIPList
	hdrSlotStdDate
	hdrSlotStdFetch
	hdrSlotCustom = 255
)

var (
	staticHeaderSlotRole = [16]ragel.FieldRole{
		hdrSlotUnknown:    roleHeaderCustom,
		hdrSlotUA:         roleHeaderUA,
		hdrSlotAccept:     roleHeaderAccept,
		hdrSlotAcceptLang: roleHeaderAcceptLang,
		hdrSlotETag:       roleHeaderETag,
		hdrSlotClientHint: roleHeaderClientHint,
		hdrSlotReferer:    roleHeaderReferer,
		hdrSlotAuth:       roleHeaderAuth,
		hdrSlotStdPlain:   roleHeaderStd,
		hdrSlotStdHost:    roleHeaderStd,
		hdrSlotStdIPList:  roleHeaderStd,
		hdrSlotStdDate:    roleHeaderStd,
		hdrSlotStdFetch:   roleHeaderStdFetch,
	}

	staticAuxHeaderPlan = func() *ragel.PropertyPlan {
		var keys []ragel.PropertyKey
		add := func(slot uint8, names ...string) {
			for _, name := range names {
				keys = append(keys, ragel.PropertyKey{Name: name, Role: ragel.Role(slot)})
			}
		}
		add(hdrSlotUA, "user-agent")
		add(hdrSlotAccept, "accept")
		add(hdrSlotAcceptLang, "accept-language")
		add(hdrSlotETag, "etag", "if-none-match")
		add(hdrSlotReferer, "referer", "origin")
		add(hdrSlotAuth, "authorization", "proxy-authorization")
		add(hdrSlotStdPlain, "accept-encoding", "accept-charset", "content-encoding", "content-language", "cache-control", "pragma", "connection", "te", "content-type")
		add(hdrSlotStdHost, "host", "x-forwarded-host")
		add(hdrSlotStdIPList, "x-forwarded-for", "x-real-ip", "cf-connecting-ip", "true-client-ip")
		add(hdrSlotStdDate, "date", "if-modified-since", "expires", "last-modified")
		add(hdrSlotStdFetch, "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-user",
			"upgrade-insecure-requests", "dnt", "priority")
		add(hdrSlotClientHint, "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
			"sec-ch-ua-arch", "sec-ch-ua-bitness", "sec-ch-ua-model", "sec-ch-ua-platform-version",
			"sec-ch-ua-wow64", "sec-ch-ua-full-version", "sec-ch-ua-full-version-list", "sec-ch-ua-form-factors")
		p, err := ragel.CompilePropertyPlan(plans.HeaderSyntax(ragel.PropertySpec{Keys: keys, HashPrefix: "FH:"}))
		if err != nil {
			panic(err)
		}
		return p
	}()

	staticReqHeaderIDToSlot = func() (tbl [256]uint8) {
		rp := plans.RequestHeaderPlan()
		for id := uint16(1); id < uint16(len(tbl)); id++ {
			name := rp.Name(id)
			if name == "" {
				break
			}
			if hit := staticAuxHeaderPlan.Identify([]byte(name)); hit.Role != 0 {
				tbl[id] = uint8(hit.Role)
			} else if hasSecCHUAPrefix(name) {
				tbl[id] = hdrSlotClientHint
			} else {
				tbl[id] = hdrSlotCustom
			}
		}
		return
	}()

	staticProxyTrustHeaderPlan = func() *ragel.PropertyPlan {
		names := []string{
			"x-forwarded-for", "x-real-ip", "cf-connecting-ip", "true-client-ip",
			"x-originating-ip", "x-client-ip", "forwarded", "x-forwarded-host",
			"x-original-url", "x-rewrite-url", "x-custom-ip-authorization",
		}
		keys := make([]ragel.PropertyKey, len(names))
		for i, name := range names {
			keys[i] = ragel.PropertyKey{Name: name, Role: 1}
		}
		p, err := ragel.CompilePropertyPlan(plans.HeaderSyntax(ragel.PropertySpec{Keys: keys, HashPrefix: "PT:"}))
		if err != nil {
			panic(err)
		}
		return p
	}()
)

func hasSecCHUAPrefix(name string) bool {
	if len(name) < 9 {
		return false
	}
	return (name[0]|32) == 's' && (name[1]|32) == 'e' && (name[2]|32) == 'c' &&
		name[3] == '-' && (name[4]|32) == 'c' && (name[5]|32) == 'h' &&
		name[6] == '-' && (name[7]|32) == 'u' && (name[8]|32) == 'a'
}

func resolveStaticHeaderSlot(name string, fm *httpFieldMeta) uint8 {
	if fm.staticHeaderSlot != 0 {
		return fm.staticHeaderSlot
	}
	var slot uint8
	if fm.reqHeaderID != 0 && int(fm.reqHeaderID) < len(staticReqHeaderIDToSlot) {
		slot = staticReqHeaderIDToSlot[fm.reqHeaderID]
	}
	if slot == 0 {
		if hit := staticAuxHeaderPlan.Identify(unsafeStrBytes(name)); hit.Role != 0 {
			slot = uint8(hit.Role)
		} else if hasSecCHUAPrefix(name) {
			slot = hdrSlotClientHint
		} else {
			slot = hdrSlotCustom
		}
	}
	fm.staticHeaderSlot = slot
	return slot
}

func classifyHTTPFieldRole(f httpParamRef, fm *httpFieldMeta) ragel.FieldRole {
	if fm.identifier {
		if f.loc == LocBody {
			return roleIdentifierBody
		}
		return roleIdentifier
	}
	switch f.loc {
	case LocPath:
		return rolePath
	case LocHeader:
		slot := resolveStaticHeaderSlot(f.name, fm)
		if int(slot) < len(staticHeaderSlotRole) {
			return staticHeaderSlotRole[slot]
		}
		return roleHeaderCustom
	case LocCookie:
		if fm.component == httpPair {
			return roleCookiePair
		}
		return roleCookieVal
	case LocQuery:
		if fm.component == httpPair {
			return roleFormPair
		}
		if fm.component == httpNameOnly {
			return roleIdentifier
		}
		return roleQueryVal
	case LocBody:
		if fm.filename && fm.container == httpMultipart && !fm.fileContent && fm.semanticValue() {
			return roleMultipartFilename
		}
		if fm.component == httpNameOnly {
			return roleIdentifierBody
		}
		if fm.component == httpPair {
			return roleFormPair
		}
		switch fm.container {
		case httpForm:
			return roleFormVal
		case httpJSON:
			return roleJSONVal
		default:
			return roleOpaqueBody
		}
	}
	return roleOpaqueBody
}

// prepareFieldRole classifies the field's compile-time FieldRole in O(1) without
// scanning raw bytes before C99. Only rare line-folded bodies or unprojected
// synthetic test cookies touch framing helpers.
func (w *HTTPRegionWorkspace) prepareFieldRole(f httpParamRef, fm *httpFieldMeta, raw []byte) ragel.FieldRole {
	if fm.keyFacts.protocol() {
		fm.preCleanFlags |= preCleanProtoKey
	}
	switch f.loc {
	case LocCookie:
		if !fm.truncated && len(raw) >= 6 && len(raw) <= cookieplan.RoleFormLimit {
			fm.selectCookieRole()
		}
	}
	return classifyHTTPFieldRole(f, fm)
}

func (w *HTTPRegionWorkspace) populatePostScanRoleMeta(i int, out ragel.RegionOutput) {
	fm := &w.views.fields[i]
	f := w.frame.batch.slots[i]
	st := out.BorrowStats()
	if st == nil {
		return
	}
	acts := out.Actions()
	width := out.Width()
	rm := &st.RawByteMask
	anc := outAnchorBits(acts, ragel.TrackRaw)

	if width <= 64 && width > 0 && st.RawTrim.LeadWS == 0 && (st.RawTrim.FirstByte == '/' || anc&ancDataPharHTTP != 0) {
		fm.preCleanFlags |= preCleanSlashOrHTTP
	}
	switch f.loc {
	case LocPath:
		if width >= 8 && (isPureBase64Mask(rm) || (rm[0]&(1<<'%') != 0)) {
			fm.preCleanFlags |= preCleanPathEncodedCand
		}
	case LocHeader:
		if !fm.truncated && !fm.broken && !fm.conflict {
			role := out.Meta().FieldRole
			slot := resolveStaticHeaderSlot(f.name, fm)
			cleanHdr, cleanETag, chShort := outIsCleanHeaderRole(out, st, acts, role, slot)
			if cleanHdr {
				switch role {
				case roleHeaderUA:
					fm.preCleanFlags |= preCleanHeaderUserAgent
				case roleHeaderAccept:
					fm.preCleanFlags |= preCleanHeaderAccept
				case roleHeaderAcceptLang:
					fm.preCleanFlags |= preCleanHeaderAcceptLang
				case roleHeaderETag:
					if cleanETag {
						fm.preCleanFlags |= preCleanETag
					}
					fm.preCleanFlags |= preCleanStdHdr
				case roleHeaderClientHint:
					if chShort {
						fm.preCleanFlags |= preCleanClientHintShort
					}
					fm.preCleanFlags |= preCleanHeaderClientHint
				case roleHeaderStd, roleHeaderStdFetch:
					fm.preCleanFlags |= preCleanStdHdr
				}
			}
			if role == roleHeaderReferer && maskHas(rm, '%') && st.URLEncBytes > 0 &&
				(st.NormByteMask[0]&(1<<'<'|1<<'>'|1<<'\''|1<<'"'|1<<'\n'|1<<'\r'|1<<0) != 0 ||
					st.NormByteMask[1]&(1<<('@'-64)|1<<('\\'-64)|1<<('{'-64)|1<<('`'-64)) != 0) {
				fm.preCleanFlags |= preCleanHdrActionablePct
			}
			if anc&ancEyJ != 0 && width >= 16 && !maskHas(rm, '.') && isPureBase64Mask(rm) &&
				f.name != "authorization" && f.name != "proxy-authorization" && f.name != "host" {
				fm.preCleanFlags |= preCleanCookieEyJHeader
			}
		}
	case LocCookie:
		if !fm.truncated && anc&ancEyJ != 0 && width >= 12 {
			fm.preCleanFlags |= preCleanCookieEyJPrefix
			if isPureBase64Mask(rm) && width <= 1536 {
				fm.preCleanFlags |= preCleanCookieEyJCookie
				if width <= 512 {
					fm.preCleanFlags |= preCleanCookieEyJArg
				}
			}
		}
	case LocBody:
		if fm.container == httpOpaque && !fm.truncated && !fm.broken && !out.Meta().ZeroDecisionEffects && maskHas(rm, '.') {
			if lf, ok := ragel.EvalLineDocOn(out, ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: 16384}, nil); ok && (lf.PlainKVRecord || lf.PlainCSV) {
				fm.preCleanFlags |= preCleanJavaLogMention
			}
		}
		if out.Meta().FieldRole == roleMultipartFilename {
			fm.preCleanFlags |= preCleanFilenameChecked
			checkFN := func(vs ragel.ViewSpec, fromPct bool) {
				if fm.preFilenameBeh != 0 {
					return
				}
				if ff, ok := httpPathNameSpec.EvalOn(out, vs); ok {
					if ff.HasSubExpr && ff.SubExprWordBits != 0 {
						fm.preCleanFlags |= preCleanFilenameLaunch
					}
					if ff.HasPercent || fromPct {
						fm.preCleanFlags |= preCleanFilenamePercent
					}
					if isUploadFilenameAttack(ff, true) {
						beh := uint8(HTTPBehaviorFileUpload)
						if ff.SafeStemChars && ff.LastExtBits&(1<<6) != 0 && ff.LastExtBits&fieldplan.ExtPrimary != 0 {
							beh = uint8(HTTPBehaviorServerScript)
						}
						fm.preFilenameBeh = beh
						if ff.SafeStemChars && ff.LastExtBits&fieldplan.ExtPrimary != 0 {
							fm.preFilenameCleanBeh = beh
						}
					}
				}
			}
			checkFN(ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: 512}, false)
			if fm.preFilenameBeh == 0 && st.URLEncBytes != 0 && width <= 512 {
				checkFN(ragel.ViewSpec{Kind: ragel.ViewPercent, Percent: viewPctLitKeepNul, MaxBytes: 512}, true)
			}
			if fm.preFilenameBeh == 0 {
				lex := outLexBits(out, ragel.TrackRaw)
				if lex&(1<<lexServerScript) != 0 {
					fm.preFilenameBeh = uint8(HTTPBehaviorServerScript)
				} else if lex&(1<<lexUploadConfig) != 0 {
					fm.preFilenameBeh = uint8(HTTPBehaviorFileUpload)
					fm.preFilenameCleanBeh = uint8(HTTPBehaviorFileUpload)
				}
			}
		}
	}
	if f.loc == LocQuery || f.loc == LocBody {
		pureHex := (rm[0]&^(uint64(0x3ff)<<'0')) == 0 && (rm[1]&^((uint64(0x3f)<<('A'-64))|(uint64(0x3f)<<('a'-64)))) == 0 && (rm[2]|rm[3]) == 0
		hexLead := width <= 384 && width&1 == 0 && pureHex && (st.RawTrim.FirstByte == '2' || st.RawTrim.FirstByte == '3' || st.RawTrim.FirstByte == '6' || st.RawTrim.FirstByte == '7')
		b64Cand := st.B64Len > 0 || (width <= 344 && width%4 != 1 && isPureBase64Mask(rm) &&
			(maskHas(rm, '=') || maskHas(rm, '+') || maskHas(rm, '/') || (st.Uppers > 0 && st.Digits > 0 && st.CaseFlips >= 2)))
		if width >= 8 && encodedScalarShape(width, rm) &&
			(anc&(ancMagicB64|ancEyJ|ancACED|ancCookieSerPfx) != 0 || hexLead || b64Cand) {
			fm.preCleanFlags |= preCleanQueryBodyEncCand
		}
		if !fm.hasNameUse(f.name, useDirective|useRoute|useTarget) && width >= 12 && width <= 512 &&
			maskHas(rm, ':') && maskHas(rm, ',') && !maskHas(rm, '%') && !maskHas(rm, '\\') && !maskHas(rm, '+') &&
			outDisplayField(out, ragel.TrackRaw, rm, fm.keyFacts.has(usePassive)) {
			fm.preCleanFlags |= preCleanScannedTags
		}
	}
}

// isStrictCleanHeaderExactSlot verifies in O(1) from StreamStats.RawByteMask
// and the static compiled header slot that the header value alphabet matches.
func isStrictCleanHeaderExactSlot(slot uint8, st *ragel.StreamStats) bool {
	if st == nil {
		return false
	}
	rm := &st.RawByteMask
	n := st.BytesTotal
	switch slot {
	case hdrSlotStdHost:
		const hostBad0 = ^uint64(1<<'-' | 1<<'.' | 1<<':' | (uint64(0x3ff) << '0'))
		const hostBad1 = ^uint64((uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)))
		return n <= 256 && (rm[0]&hostBad0)|(rm[1]&hostBad1) == 0 &&
			st.RawTrim.FirstByte != '.' && st.RawTrim.FirstByte != ':' && st.RawTrim.FirstByte != '-'
	case hdrSlotStdIPList:
		const ipBad0 = ^uint64(1<<' ' | 1<<',' | 1<<'.' | 1<<':' | (uint64(0x3ff) << '0'))
		const ipBad1 = ^uint64((uint64(0x3f) << ('A' - 64)) | (uint64(0x3f) << ('a' - 64)))
		return n <= 256 && (rm[0]&ipBad0)|(rm[1]&ipBad1) == 0
	case hdrSlotStdDate:
		const dateBad0 = ^uint64(1<<' ' | 1<<',' | 1<<':' | 1<<'-' | 1<<'+' | (uint64(0x3ff) << '0'))
		const dateBad1 = ^uint64((uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)))
		return n >= 16 && n <= 40 && (rm[0]&dateBad0)|(rm[1]&dateBad1) == 0
	case hdrSlotETag:
		return n >= 4 && n <= 96 && st.RawTrim.LastByte == '"'
	default:
		return true
	}
}

// originalSpan binds a value by its physical coordinates. A width change
// attaches a distinct source obligation before any projection can win.
// Run extensions call this before the later slot reaches field admission.
func (w *HTTPRegionWorkspace) originalSpan(i int) HTTPFieldSpan {
	f := &w.budget.fold
	b := &w.frame.batch
	if f.original == nil || b.slots[i].loc != LocBody || i >= len(b.rawSlices) {
		return HTTPFieldSpan{}
	}
	m := &w.views.fields[i]
	if m.preFoldedEnd > m.preFoldedStart {
		return HTTPFieldSpan{int(m.preFoldedStart), int(m.preFoldedEnd)}
	}
	raw := b.rawSlices[i]
	field := locateField(f.entity, raw, &b.slots[i], m)
	span := f.wireWindow(field.Start, field.End, f.base+f.original.Width())
	if span.End-span.Start <= len(raw) || uint64(span.End) > uint64(^uint32(0)) {
		return HTTPFieldSpan{}
	}
	return span
}
