//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
)

// HTTPBehavior identifies a combination of syntax on a single field and
// track. A zero value means that no independent behavior was confirmed.
type HTTPBehavior uint8

const (
	HTTPBehaviorCallback HTTPBehavior = iota + 1
	HTTPBehaviorCommand
	HTTPBehaviorTemplateProbe
	HTTPBehaviorSQL
	HTTPBehaviorExternalEntity
	HTTPBehaviorSystemPath
	HTTPBehaviorActiveMarkup
	HTTPBehaviorServerScript
	// HTTPBehaviorPromptDirective identifies an instruction scoped to
	// an explicit prompt field or user message. It is observation-only.
	HTTPBehaviorPromptDirective
	// HTTPBehaviorDeserialization identifies format-verified binary, bytecode,
	// polymorphic-type, or Phar-archive deserialization payloads.
	HTTPBehaviorDeserialization
	// HTTPBehaviorSSRF identifies parser-differential URL authority or internal/cloud
	// metadata server-side request forgery targets.
	HTTPBehaviorSSRF
	// HTTPBehaviorTrustHeaderPoison identifies spoofed, obfuscated, conflicting,
	// or payload-injected proxy client-IP, Host, and routing override headers.
	HTTPBehaviorTrustHeaderPoison
	// HTTPBehaviorSmuggling identifies dual-view HTTP/1.x CL/TE desynchronization,
	// obfuscated transfer framing, forbidden chunk trailers, or embedded request lines.
	HTTPBehaviorSmuggling
	// HTTPBehaviorDomainViolation identifies high-certainty violation of a route
	// parameter's learned business semantic domain lattice.
	HTTPBehaviorDomainViolation
	// HTTPBehaviorAuthTamper identifies corroborated token tampering.
	HTTPBehaviorAuthTamper
	// HTTPBehaviorOpenRedirect confirms a navigation target with an
	// authority or scheme ambiguity. It is observation-only.
	HTTPBehaviorOpenRedirect
	// HTTPBehaviorQueryOperator identifies a complete query-language
	// operation or a directory filter breakout. It is observation-only.
	HTTPBehaviorQueryOperator

	// HTTPBehaviorHeaderBoundary is a header transition in a single
	// parameter. It makes no assertion about the outer wire framing.
	HTTPBehaviorHeaderBoundary

	// HTTPBehaviorJSONParser identifies parser-differential JSON structures.
	// It is observation-only.
	HTTPBehaviorJSONParser

	// HTTPBehaviorFileUpload confirms a spoofed executable filename,
	// server-side upload configuration hijack, or disguised file upload.
	// It is observation-only.
	HTTPBehaviorFileUpload

	// HTTPBehaviorHPP identifies parameter-pollution container, separator,
	// or authority conflicts. It is observation-only.
	HTTPBehaviorHPP

	// HTTPBehaviorEmbeddedSmuggling identifies protocol framing or desync
	// conflicts inside a field record. It is observation-only.
	HTTPBehaviorEmbeddedSmuggling

	httpBehaviorMax = HTTPBehaviorEmbeddedSmuggling
)

// MaxHTTPBehavior returns the highest defined HTTPBehavior ordinal for closed-schema telemetry.
func MaxHTTPBehavior() HTTPBehavior { return httpBehaviorMax }

// HTTPBehaviorEvidence is a copyable audit record. Index is the zero-based
// input field index, like HTTPRegion.Index. Its field may be outside top-K.
// No user-supplied names, values or pointers are retained.
type HTTPBehaviorEvidence struct {
	Kind     HTTPBehavior
	Track    ragel.TrackKind
	Index    int
	Location ParamLocation
}

// Auth headers carry a credential contract. An unsigned object in an
// arbitrary application field has no such contract. Preserve the observation
// and let independent evidence, including the request model, decide.
func (s *HTTPScanStats) tokenThreat(m classicalInspectMatch, f httpParamRef, data []byte) bool {
	if m.chain == "" {
		return m.isThreat
	}
	obs := m.jwtObservation()
	s.JWT |= obs
	if obs == JWTUnsigned {
		switch f.name {
		case "authorization", "proxy-authorization", "x-auth-token", "access_token", "id_token", "refresh_token",
			"token", "jwt", "auth_token":
			return true
		}
		if hasPrivilegedJWTClaims(data) || nonCanonicalAlgNoneOrForgedJWT(data) {
			return true
		}
		return false
	}
	return m.isThreat
}

func httpBehaviorTier(kind HTTPBehavior, basis HTTPBehaviorBasis) uint8 {
	if kind == 0 {
		return 0
	}
	if kind == HTTPBehaviorSmuggling {
		return 5
	}
	if basis != HTTPBasisUnknown {
		return 4
	}
	switch kind {
	case HTTPBehaviorCallback, HTTPBehaviorJSONParser, HTTPBehaviorFileUpload, HTTPBehaviorHPP, HTTPBehaviorEmbeddedSmuggling:
		return 1
	case HTTPBehaviorSQL, HTTPBehaviorTemplateProbe, HTTPBehaviorTrustHeaderPoison, HTTPBehaviorPromptDirective:
		return 2
	default:
		return 3
	}
}

func isBenignStandaloneORMField(sc *ragel.Scratch, e *payloadRulesEngine, rawSlice []byte, f httpParamRef, meta *httpFieldMeta) bool {
	customHeader := f.loc == LocHeader && !reservedHTTPKey([]byte(f.name))
	if f.loc != LocBody && f.loc != LocQuery && f.loc != LocCookie && !customHeader {
		return false
	}
	fl, id := &e.flags, &e.ids
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && (!sc.Stats.HasDecoded || meta.truncated || sc.Stats.NormLen == 0) {
			break
		}
		if sc.TrackHasFlag(tr, fl.hardSQLUnionNull) || sc.TrackHasFlag(tr, fl.doubleDash) ||
			sc.TrackUnfencedHits(tr, id.sqlTimeBlind) != 0 {
			return false
		}
	}
	if !(sc.TrackHasFlag(ragel.TrackRaw, fl.standaloneSQL) ||
		(sc.Stats.HasDecoded && sc.TrackHasFlag(ragel.TrackDecoded, fl.standaloneSQL)) ||
		hasWrappedMapperOrPingSQLPrefix(rawSlice) ||
		(sc.Stats.HasDecoded && !meta.truncated && sc.Stats.NormLen > 0 && hasWrappedMapperOrPingSQLPrefix(sc.NormBytes()))) {
		return false
	}
	percentCarrier := f.loc == LocQuery || f.loc == LocCookie || customHeader || (f.loc == LocBody && meta.container == httpForm)
	if percentCarrier && (sc.Stats.URLEncBytes != 0 || maskHas(&sc.Stats.RawByteMask, '%')) && hasSelectivePercentAlnum(rawSlice) {
		return false
	}
	if hasSemiDashSQLTail(rawSlice, &sc.Stats.RawByteMask, sc.Stats.BytesTotal == len(rawSlice)) ||
		(sc.Stats.HasDecoded && !meta.truncated && sc.Stats.NormLen > 0 &&
			hasSemiDashSQLTail(sc.NormBytes(), &sc.Stats.NormByteMask, true)) {
		return false
	}
	if meta.container == httpJSON && sc.Stats.URLEncBytes == 0 {
		return isVerifiedORMQueryView(rawSlice, true)
	}
	if sc.Stats.HasDecoded && (sc.Stats.HTMLEntCount == 0 || sc.Stats.URLEncBytes > 0) && !meta.truncated && sc.Stats.NormLen > 0 {
		return isVerifiedORMQueryBytes(sc.NormBytes())
	}
	return isVerifiedORMQueryBytes(rawSlice)
}

func hasSemiDashSQLTail(b []byte, m *[4]uint64, fullMask bool) bool {
	if fullMask && m[0]&(1<<';'|1<<'-') != (1<<';'|1<<'-') {
		return false
	}
	for i := 0; i+2 < len(b); {
		j := findByte(b[i:], ';')
		if j < 0 {
			return false
		}
		i += j + 1
		if i+1 < len(b) && b[i] == '-' && b[i+1] == '-' {
			return true
		}
		if i+2 < len(b) && b[i] == ' ' && b[i+1] == '-' && b[i+2] == '-' {
			return true
		}
	}
	return false
}

// captureBehavior runs before top-K admission and before the scanner reuses
// its lane. A decoded operator must not corroborate a raw-only chain.
func (w *HTTPRegionWorkspace) captureBehavior(index int, sc *ragel.Scratch, v *PVec2x, labels bool) {
	st := &sc.Stats
	if w.context.screen && !w.context.securityReport.active && !w.context.telemetry.active {
		if st.BytesTotal >= 16 && st.NullBytes == 0 &&
			(st.URLEncBytes != 0 || st.Backslashes != 0 || sc.TrackReg(ragel.TrackRaw, w.engine.regs.activeMarkup) != 0) {
			w.captureMarkupRegion(index, sc)
		}
		if !st.HasFences {
			m, f := &w.views.fields[index], w.frame.batch.slots[index]
			if m.filename || f.loc == LocPath {
				w.captureLocationProof(index, f, m, sc)
			} else if f.loc == LocQuery || f.loc == LocBody {
				mask0 := st.RawByteMask[0] | st.NormByteMask[0]
				if st.BytesTotal >= 14 && !m.literal &&
					(mask0&(1<<'\n') != 0 || m.container == httpJSON && (st.Backslashes != 0 || maskHas(&st.RawByteMask, '\\'))) {
					w.captureRequestRecord(index, f, m, sc)
				}
				if (mask0&(1<<'='|1<<':'|1<<'*') != 0 || st.HighBytes != 0) && w.captureQuerySyntax(index, f, m, sc) {
					return
				}
				if mayCaptureDestination(f, m, w.frame.batch.rawSlices[index], st) {
					w.captureDestination(index, f, m, sc)
				}
			}
		}
	}
	// Both complete tracks have empty byte-level witnesses and no
	// behavior flags. Check independent sources of evidence before
	// reusing that result. Roles still apply to ordinary text.
	if w.embed.witness.ready && w.embed.witness.morphologyOnly {
		m, f := &w.views.fields[index], &w.frame.batch.slots[index]
		if m.argument == 0 && !m.filename && sc.TrackReg(ragel.TrackRaw, w.engine.regs.attributeEnd) == 0 &&
			(!st.HasDecoded || sc.TrackReg(ragel.TrackDecoded, w.engine.regs.attributeEnd) == 0) && !classicalKeyMayChangeView(f.name) {
			if st.BytesTotal >= 16 && (f.loc == LocQuery || f.loc == LocBody) && m.component == httpValueOnly && !m.identifier {
				w.captureDirective(index, *f, m, sc)
			}
			if w.context.screen && !st.HasFences && !w.context.securityReport.active && !w.context.telemetry.active {
				w.captureObfuscation(index, sc, v)
			}
			return
		}
	}
	w.inspectFieldBehavior(index, sc, v, labels)
}

func mayCaptureDestination(f httpParamRef, m *httpFieldMeta, raw []byte, st *ragel.StreamStats) bool {
	if len(raw) < 6 || len(raw) > 3*maxProofBytes || m.literal || m.filename || m.fileContent ||
		m.truncated || m.conflict || m.broken || m.overflow || m.noTrack ||
		m.component == httpNameOnly && !m.textPair {
		return false
	}
	if st.RawByteMask[0]&(1<<'/'|1<<':'|1<<'%') == 0 && st.NormByteMask[0]&(1<<'/'|1<<':') == 0 &&
		st.NormByteMask[1]&(1<<('\\'-64)) == 0 && st.Backslashes == 0 && st.HighBytes == 0 {
		return false
	}
	if st.BytesTotal == len(raw) && st.URLEncBytes == 0 && st.Backslashes == 0 && st.HighBytes == 0 &&
		st.NormHighBytes == 0 && st.NullBytes == 0 &&
		st.RawByteMask[0]&(1<<'%') == 0 && (st.RawByteMask[1]|st.NormByteMask[1])&(1<<('\\'-64)) == 0 {
		fb := st.RawTrim.FirstByte
		if fb == '/' {
			return raw[0] != '/' || raw[1] == '/' || raw[1] <= ' ' ||
				st.RawByteMask[0]&(1<<'?'|1<<':') != 0 ||
				len(f.name) == 4 && (f.name[0]|0x20) == 'f'
		}
		if !isASCIIAlphaByte(fb) || st.RawByteMask[0]&(1<<':') == 0 {
			return false
		}
		if st.RawTrim.LeadWS == 0 && len(raw) > 33 && findByte(raw[:33], ':') < 0 {
			return false
		}
	}
	return true
}

func classicalKeyMayChangeView(name string) bool {
	java, dollar := isPolymorphicTypeKeyName(name)
	return java || dollar || len(name) >= 9 && hasPrototypePollutionPath(name)
}

func (w *HTTPRegionWorkspace) inspectFieldBehavior(index int, sc *ragel.Scratch, v *PVec2x, labels bool) {
	st := &sc.Stats
	f := w.frame.batch.slots[index]
	meta := &w.views.fields[index]
	cache := &w.embed.witness
	var pendingGhost ghostBitsMatch
	var hasPendingGhost bool
	var ghostSer SerializedContentFlags
	var ghostSerState serializationState
	if w.context.screen && !st.HasFences {
		rawSlice := w.frame.batch.rawSlices[index]
		allowCRLF := f.loc == LocHeader || f.loc == LocQuery || f.loc == LocCookie || f.loc == LocPath
		gm, ok := cache.ghost, cache.ghostOK
		if !cache.ready || meta.filename || (!allowCRLF && gm.flags&HTTPGhostBitsHeaderCRLF != 0) {
			gm, ok = inspectGhostBitsWithStats(rawSlice, meta.filename, allowCRLF, st)
		}
		w.frame.batch.stats.SerializedContent |= gm.serialized
		ghostSer = gm.serialized
		ghostSerState = gm.serialState
		if ok {
			w.frame.batch.stats.GhostBits |= gm.flags
			pendingGhost, hasPendingGhost = gm, gm.behavior != 0
		}
	}
	var observed HTTPBehavior
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		mask, data := &st.RawByteMask, w.frame.batch.rawSlices[index]
		if tr == ragel.TrackDecoded {
			if !st.HasDecoded || meta.truncated || st.NormLen == 0 {
				break
			}
			mask, data = &st.NormByteMask, sc.NormBytes()
		}
		// The track has no chain activity, behavior flag or primitive.
		// Attribute boundaries have independent registers. Argument, key,
		// filename and directive checks still run for the individual field.
		if cache.ready && cache.morphologyOnly && sc.TrackReg(tr, w.engine.regs.attributeEnd) == 0 {
			continue
		}
		kind := fieldBehavior(sc, w.engine, v, tr, mask, data, f.loc, f.name, meta)
		if kind == 0 && mask[0]&(1<<':') != 0 && sc.TrackUnfencedHits(tr, w.engine.ids.xssPseudoProto) != 0 &&
			(f.loc == LocQuery || f.loc == LocCookie || meta.container == httpForm || meta.container == httpJSON) &&
			meta.component == httpValueOnly && !meta.truncated && !meta.conflict && !meta.broken && !meta.overflow &&
			!meta.filename && !st.HasFences && linkRole([]byte(f.name)) {
			p, ok := unfencedSpan(sc, tr, w.engine.ids.xssPseudoProto)
			if ok && p.from == 0 && p.to < len(data) && linkCallEnd(data, p) == len(data) {
				kind = HTTPBehaviorActiveMarkup
			}
		}
		if observed != 0 && kind != observed {
			return
		}
		if kind != 0 {
			basis := behaviorBasis(sc, w.engine, tr, kind, f.loc, data)
			tier := httpBehaviorTier(kind, basis)
			if tier > w.context.evidenceTier {
				w.context.evidence = HTTPBehaviorEvidence{Kind: kind, Track: tr, Index: index, Location: f.loc}
				w.context.evidenceTier = tier
				if w.values.shadowing {
					w.values.basis = basis
				}
			}
			// A raw observation can precede a complete relation on the
			// decoded track. Require an independent match of the same
			// behavior there. Replace the entire witness, never its basis
			// alone. A tie keeps the original track.
			if tr == ragel.TrackRaw && basis == HTTPBasisUnknown {
				observed = kind
				continue
			}
			return
		}
	}
	if observed != 0 {
		return
	}
	if meta.argument != 0 {
		if kind, field, state := argumentBehavior(sc, f, meta); kind != 0 {
			if !(kind == HTTPBehaviorSQL && state != nil && state.at(0) == argSelect &&
				isBenignStandaloneORMField(sc, w.engine, w.frame.batch.rawSlices[index], f, meta)) {
				basis := argumentBasis(state, field, kind, f.loc)
				tier := httpBehaviorTier(kind, basis)
				if tier > w.context.evidenceTier {
					w.context.evidence = HTTPBehaviorEvidence{Kind: kind, Track: ragel.TrackRaw, Index: index, Location: f.loc}
					w.context.evidenceTier = tier
					if w.values.shadowing {
						w.values.basis = basis
					}
				}
				if field != nil && w.budget.source != nil {
					o := &w.budget.source.Fields[index]
					o.ArgumentEncoding, o.ArgumentChanges = field.Encoding, field.Changes
				}
			}
		}
	}
	if st.BytesTotal >= 16 && (f.loc == LocQuery || f.loc == LocBody) && meta.component == httpValueOnly && !meta.filename && !meta.identifier {
		w.captureDirective(index, f, meta, sc)
	}
	if w.context.screen && !st.HasFences {
		if hasPendingGhost {
			kind := HTTPBehavior(pendingGhost.behavior)
			tier := httpBehaviorTier(kind, HTTPBasisUnknown)
			if tier > w.context.evidenceTier {
				w.context.evidence = HTTPBehaviorEvidence{
					Kind:     kind,
					Track:    ragel.TrackDecoded,
					Index:    index,
					Location: f.loc,
				}
				w.context.evidenceTier = tier
				if w.values.shadowing {
					w.values.basis = HTTPBasisUnknown
				}
			}
			return
		}
		rawSlice := w.frame.batch.rawSlices[index]
		allowSSRF := !w.context.securityReport.active && !w.context.telemetry.active && !meta.filename
		reuse := cache.ready && !classicalKeyMayChangeView(f.name)
		cm, ok := cache.raw, cache.rawOK
		if !reuse || (!allowSSRF && cm.family == ClassSSRF) {
			cm, ok = inspectMaskedClassicalKey(rawSlice, f.name, st.RawByteMask, st.BytesTotal, allowSSRF)
		}
		serFlags := ghostSer | cm.serialized
		serState := mergeSerializationState(ghostSerState, cm.serialState)
		var threat bool
		if cm.chain != "" || cm.isThreat {
			threat = w.frame.batch.stats.tokenThreat(cm, f, rawSlice)
		}
		unrecordedScript := ok && threat && cm.family == ClassCodeWebShell && cm.behavior == 0
		if ok && threat && cm.behavior != 0 && !(labels && cm.chain == "js_prototype_pollution") {
			kind := HTTPBehavior(cm.behavior)
			tier := httpBehaviorTier(kind, HTTPBasisUnknown)
			if tier > w.context.evidenceTier {
				w.context.evidence = HTTPBehaviorEvidence{
					Kind:     kind,
					Track:    ragel.TrackRaw,
					Index:    index,
					Location: f.loc,
				}
				w.context.evidenceTier = tier
				if w.values.shadowing {
					w.values.basis = HTTPBasisUnknown
				}
			}
			w.frame.batch.stats.SerializedContent |= serFlags
			return
		}
		normPureCaseFold := st.BytesTotal == len(rawSlice) && st.NormLen == st.BytesTotal &&
			!st.QueryPlusDecoded && st.RawByteMask[0]&((1<<'%')|(1<<'&')|(1<<'+')) == 0 && st.RawByteMask[1]&(1<<('\\'-64)) == 0
		if st.HasDecoded && st.NormLen > 0 && (!meta.truncated || maskHas(&st.NormByteMask, '<') && maskHas(&st.NormByteMask, '!')) && !normPureCaseFold {
			cmDec, okDec := cache.decoded, cache.decodedOK
			if !reuse || !cache.decodedReady || (!allowSSRF && cmDec.family == ClassSSRF) {
				cmDec, okDec = inspectMaskedClassicalKey(sc.NormBytes(), f.name, st.NormByteMask, st.NormLen, allowSSRF)
			}
			if meta.truncated && (!okDec || !cmDec.isThreat || cmDec.behavior != clsBehXXE) {
				cmDec, okDec = classicalInspectMatch{}, false
			}
			serFlags |= cmDec.serialized
			if cmDec.serialized != 0 || cmDec.serialState != serialStateNone {
				serState = mergeSerializationState(serState, cmDec.serialState)
			}
			var decThreat bool
			if cmDec.chain != "" || cmDec.isThreat {
				decThreat = w.frame.batch.stats.tokenThreat(cmDec, f, sc.NormBytes())
			}
			if okDec && decThreat {
				threat = true
				if (cmDec.family == ClassCodeWebShell || (st.URLEncBytes != 0 && maskHas(&st.NormByteMask, '{'))) && cmDec.behavior == 0 {
					unrecordedScript = true
				}
			}
			if okDec && decThreat && cmDec.behavior != 0 && !(labels && cmDec.chain == "js_prototype_pollution") {
				kind := HTTPBehavior(cmDec.behavior)
				tier := httpBehaviorTier(kind, HTTPBasisUnknown)
				if tier > w.context.evidenceTier {
					w.context.evidence = HTTPBehaviorEvidence{
						Kind:     kind,
						Track:    ragel.TrackDecoded,
						Index:    index,
						Location: f.loc,
					}
					w.context.evidenceTier = tier
					if w.values.shadowing {
						w.values.basis = HTTPBasisUnknown
					}
				}
				w.frame.batch.stats.SerializedContent |= serFlags
				return
			}
		}
		w.frame.batch.stats.SerializedContent |= serFlags
		if !threat && !hasPendingGhost && ok && cm.jwtObservation() == JWTUnsigned && !hasPrivilegedJWTClaims(rawSlice) {
			meta.benignUnsignedJWT = true
		}
		if serFlags != 0 && serState == serialStateVerifiedBenign && !threat && !hasPendingGhost && !meta.truncated && !meta.broken &&
			st.HTMLEntCount == 0 && (meta.container == httpJSON || (!maskHas(&st.NormByteMask, '\\') && st.HexUniEsc == 0)) {
			meta.benignSerialized = true
			// Also mark any companion httpNameOnly discriminator slot ("@type", "@class", "$type") in the same JSON scope
			if index > 0 && meta.container == httpJSON {
				for back := index - 1; back >= 0 && index-back <= 4; back-- {
					pm := &w.views.fields[back]
					if pm.container == httpJSON && pm.component == httpNameOnly && pm.scope == meta.scope {
						if isJ, isD := isPolymorphicTypeKeyName(w.frame.batch.slots[back].name); isJ || isD {
							pm.benignSerialized = true
						}
					}
				}
			}
		} else if f.loc == LocBody && meta.container == httpOpaque && !threat && !hasPendingGhost &&
			v[Dim2xSubDeserJavaJSON] >= 0.70 && isStructuredLogOrBuildJavaMention(rawSlice) {
			meta.benignSerialized = true
		}
		if allowSSRF && (!threat || unrecordedScript) {
			w.captureObfuscation(index, sc, v)
		}
	}
}

// The morphological projection certifies the original primitive set only.
// Encoded tokens can still have independent evidence. Consult the live
// track masks before this lane is reused, including on the short path.
func (w *HTTPRegionWorkspace) captureObfuscation(index int, sc *ragel.Scratch, v *PVec2x) {
	st := &sc.Stats
	meta := &w.views.fields[index]
	f := &w.frame.batch.slots[index]
	rawSlice := w.frame.batch.rawSlices[index]
	var normSlice []byte
	hasNorm := st.HasDecoded && st.NormLen > 0 && !meta.truncated
	rawMask := &st.RawByteMask
	viewMask := rawMask
	if hasNorm {
		normSlice = sc.NormBytes()
		viewMask = &st.NormByteMask
	}
	tr := ragel.TrackRaw
	if hasNorm {
		tr = ragel.TrackDecoded
	}
	var beh HTTPBehavior
	if (f.loc != LocHeader || f.name == "user-agent") && !meta.filename &&
		v[Dim2xSuppressSourceCode] < .50 && v[Dim2xSuppressMinifiedJS] < .50 && v[Dim2xSuppressArticleHTML] < .50 {
		// NUL elision, computed receivers and backticks do not depend on a
		// fixed literal. A partial scan cannot certify the absence of a cue.
		immediate := st.BytesTotal != len(rawSlice) || maskHas(viewMask, 0) || maskHas(viewMask, '`') ||
			maskHas(viewMask, '[') && maskHas(viewMask, '(') || sc.TrackHasFlag(tr, w.engine.flags.httpExecutable)
		if mayInspectObfuscatedParam(rawSlice, rawMask, viewMask, f, meta, immediate) {
			beh = inspectHTTPObfuscatedParameter(rawSlice, normSlice, hasNorm, rawMask, viewMask, f, meta, v, immediate)
		}
	}
	if beh == 0 {
		// Every launch takes a separator. Browser expressions require a
		// tag, a call or an assignment. JSON escapes can introduce any
		// of these on the private field view.
		const syntax = 1<<' ' | 1<<'\t' | 1<<'<' | 1<<'>' | 1<<'(' | 1<<'=' | 1<<':' | 1<<'+' | 1<<';' | 1<<'&' | 1<<'\r' | 1<<'\n' | 1<<'*' | 1<<'%' | 1<<'$'
		if !sc.HasFlag(w.engine.flags.headerTransition) && !sc.HasFlag(w.engine.flags.templateRuntime) &&
			!sc.HasFlag(w.engine.flags.sliceProgram) && !sc.HasFlag(w.engine.flags.nativeWord) && !sc.HasFlag(w.engine.flags.nativeBinding) &&
			(rawMask[0]|viewMask[0])&syntax == 0 && (rawMask[1]|viewMask[1])&(1<<('|'&63)|1<<(0x60&63)|1<<('{'&63)|1<<('['&63)|1<<('@'&63)) == 0 &&
			(rawMask[0]|viewMask[0])&(1<<'\''|1<<'"') == 0 &&
			st.HighBytes == 0 && (rawMask[0]|viewMask[0])&(1<<8|1<<'\f'|1<<'\v') == 0 && (!hasNorm || st.NormHighBytes == 0) && (meta.container != httpJSON || !maskHas(rawMask, '\\')) &&
			!(maskHas(viewMask, '\\') && maskHas(viewMask, '{') && maskHas(viewMask, '}')) {
			opaquePlain := f.loc == LocBody && meta.container == httpOpaque && meta.plainText && !meta.markdown &&
				meta.semanticValue() && !meta.fileContent && !meta.filename && meta.invalidEscapes == 0 && isFullFieldScan(rawSlice, *f, meta, st)
			if meta.literal || !wholeHTTPArgument(rawSlice, *f, meta, st) && !opaquePlain {
				return
			}
			if mayBeEncodedScalarMask(rawSlice, rawMask) {
				beh, tr = encodedScalar(rawSlice).behavior(), ragel.TrackDecoded
			}
			if beh == 0 && st.URLEncBytes != 0 && (f.loc == LocQuery || meta.container == httpForm) {
				beh = encodedParameterProof(rawSlice, st).behavior()
			}
			if beh == 0 && len(rawSlice) >= 6 && len(rawSlice) <= 64 && (rawSlice[0] == '/' || sliceHasPrefixASCII(rawSlice, "http/")) {
				if p := hppNamedScalarMasked([]byte(f.name), rawSlice, rawMask); p.family != "" {
					beh, tr = p.behavior(), ragel.TrackRaw
				}
			}
			if beh == 0 && ((rawMask[0]|viewMask[0])&(1<<'.'|1<<':'|1<<'/'|1<<';') != 0 ||
				(rawMask[1]|viewMask[1])&(1<<('\\'&63)|1<<('~'&63)) != 0 ||
				len(rawSlice) >= 3 && len(rawSlice) <= 4) {
				pureLongDot := st.URLEncBytes == 0 && !hasNorm && len(rawSlice) > 4 &&
					(rawMask[0]|viewMask[0])&(1<<':'|1<<'/'|1<<';'|1<<'=') == 0 &&
					(rawMask[1]|viewMask[1])&(1<<('\\'&63)|1<<('~'&63)) == 0 &&
					(rawMask[2]|rawMask[3]|viewMask[2]|viewMask[3]) == 0
				if p := uploadFilenameMasked(rawSlice, false, rawMask); p.family != "" {
					beh, tr = p.behavior(), ragel.TrackRaw
				} else if !pureLongDot {
					if p := fieldResourcePathProofMasked(rawSlice, f.name, rawMask); p.family != "" {
						beh, tr = p.behavior(), ragel.TrackRaw
					} else if st.URLEncBytes != 0 && len(rawSlice) <= 512 {
						var ubuf [512]byte
						var umask [4]uint64
						if dec, ok := singlePercentDecodeKeepNulMask(rawSlice, f.loc == LocQuery || meta.container == httpForm, ubuf[:0], &umask); ok {
							if p := uploadFilenameMasked(dec, false, &umask); p.family != "" {
								beh, tr = p.behavior(), ragel.TrackDecoded
							} else if p := fieldResourcePathProofMasked(dec, f.name, &umask); p.family != "" {
								beh, tr = p.behavior(), ragel.TrackDecoded
							}
						}
					} else if hasNorm {
						if p := uploadFilenameMasked(normSlice, false, viewMask); p.family != "" {
							beh, tr = p.behavior(), ragel.TrackDecoded
						} else if p := fieldResourcePathProofMasked(normSlice, f.name, viewMask); p.family != "" {
							beh, tr = p.behavior(), ragel.TrackDecoded
						}
					}
				}
			}
		} else {
			if !hasNorm && (meta.container != httpJSON || !maskHas(rawMask, '\\')) && maskHas(rawMask, '/') &&
				!sc.HasFlag(w.engine.flags.headerTransition) && scalarProduct(rawSlice) {
				if p := uploadFilenameMasked(rawSlice, false, rawMask); p.family != "" {
					w.recordFieldProof(index, f.loc, p.behavior(), ragel.TrackRaw)
				} else if p := resourcePathProofMasked(rawSlice, rawMask); p.family != "" {
					w.recordFieldProof(index, f.loc, p.behavior(), ragel.TrackRaw)
				}
				return
			}
			beh, tr = w.completeArgument(*f, meta, sc, rawSlice, hasNorm)
		}
	}
	if beh == 0 || beh == HTTPBehaviorSQL && isBenignStandaloneORMField(sc, w.engine, rawSlice, *f, meta) {
		return
	}
	if (meta.markdown || eqFoldASCII([]byte(f.name), "markdown")) &&
		(beh == HTTPBehaviorEmbeddedSmuggling || beh == HTTPBehaviorHPP || beh == HTTPBehaviorAuthTamper) {
		return
	}
	w.recordFieldProof(index, f.loc, beh, tr)
}

func fieldResourcePathProof(b []byte, fieldName string) scalarProof {
	return fieldResourcePathProofMasked(b, fieldName, nil)
}

func mayInspectObfuscatedParam(rawSlice []byte, rawMask, viewMask *[4]uint64, f *httpParamRef, meta *httpFieldMeta, immediate bool) bool {
	if f.loc == LocCookie {
		return immediate && !meta.truncated && len(rawSlice) > 0
	}
	if f.loc == LocHeader {
		return len(rawSlice) > 0
	}
	if (f.loc == LocQuery || f.loc == LocBody) && len(rawSlice) > 4096 {
		return true
	}
	if meta.truncated || len(rawSlice) == 0 {
		return false
	}
	if (f.loc == LocQuery || f.loc == LocBody) && !immediate {
		if meta.component == httpNameOnly {
			return f.loc == LocBody
		}
		if meta.component != httpValueOnly || len(rawSlice) < 12 {
			return false
		}
		if rawMask[0]&(1<<'"'|1<<'%') == 0 && rawMask[1]&(1<<('\\'-64)) == 0 &&
			viewMask[0]&(1<<'%') == 0 && !isPureBase64Mask(rawMask) {
			return false
		}
	}
	return true
}

func fieldResourcePathProofMasked(b []byte, fieldName string, m *[4]uint64) scalarProof {
	p := resourcePathProofMasked(b, m)
	if p.chain == "protocol_relative_rfi" && passiveResourceKey(fieldName) {
		return scalarProof{}
	}
	return p
}

func hasLocalExplanation(fields []httpFieldMeta) bool {
	for i := range fields {
		if a := fields[i].island; a.end > a.start && a.label != 0 {
			return true
		}
	}
	return false
}

func (w *HTTPRegionWorkspace) recordFieldProof(index int, loc ParamLocation, beh HTTPBehavior, tr ragel.TrackKind) {
	// A field hint can contribute an alert but cannot displace an
	// independently verified behavior or a localized structure.
	switch beh {
	case HTTPBehaviorServerScript, HTTPBehaviorSystemPath:
		if loc != LocQuery && loc != LocBody {
			break
		}
		fallthrough
	case HTTPBehaviorEmbeddedSmuggling, HTTPBehaviorJSONParser, HTTPBehaviorFileUpload, HTTPBehaviorHPP:
		if w.context.fieldHint.Kind == 0 || httpBehaviorTier(beh, HTTPBasisUnknown) > httpBehaviorTier(w.context.fieldHint.Kind, HTTPBasisUnknown) {
			w.context.fieldHint = HTTPBehaviorEvidence{Kind: beh, Track: tr, Index: index, Location: loc}
		}
		return
	}
	tier := httpBehaviorTier(beh, HTTPBasisUnknown)
	if tier > w.context.evidenceTier {
		w.context.evidence = HTTPBehaviorEvidence{Kind: beh, Track: tr, Index: index, Location: loc}
		w.context.evidenceTier = tier
		if w.values.shadowing {
			w.values.basis = HTTPBasisUnknown
		}
	}
}

func (p scalarProof) behavior() HTTPBehavior {
	switch p.family {
	case ClassSSTI, ClassJNDI:
		return HTTPBehaviorTemplateProbe
	case ClassSQLi:
		return HTTPBehaviorSQL
	case ClassCMDi:
		return HTTPBehaviorCommand
	case ClassXSS:
		return HTTPBehaviorActiveMarkup
	case ClassAuthTamper:
		return HTTPBehaviorAuthTamper
	case ClassSSRF:
		return HTTPBehaviorSSRF
	case ClassOpenRedirect:
		return HTTPBehaviorOpenRedirect
	case ClassCRLF:
		return HTTPBehaviorHeaderBoundary
	case ClassNoSQLiLDAPi:
		return HTTPBehaviorQueryOperator
	case ClassPathTraversal:
		return HTTPBehaviorSystemPath
	case ClassCodeWebShell:
		return HTTPBehaviorServerScript
	case ClassFileUpload:
		return HTTPBehaviorFileUpload
	case ClassJSONParser:
		return HTTPBehaviorJSONParser
	case ClassHPP:
		return HTTPBehaviorHPP
	case ClassDeserialization:
		return HTTPBehaviorDeserialization
	case ClassXXE:
		return HTTPBehaviorExternalEntity
	case ClassHTTPSmuggling:
		return HTTPBehaviorEmbeddedSmuggling
	}
	return 0
}

func (w *HTTPRegionWorkspace) completeArgument(f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch, raw []byte, hasNorm bool) (HTTPBehavior, ragel.TrackKind) {
	st := &sc.Stats
	if m.component == httpPair {
		// Only a self-identifying fragment may own the pair separator.
		// A property-shaped form name followed by a value is not JS.
		if !m.broken && !m.conflict && !m.overflow && !m.truncated && !m.noTrack && !m.identifier &&
			!m.filename && !m.literal && m.invalidEscapes == 0 && st.NullBytes == 0 && completeFormPair(raw, f, m, st) {
			if pairedBrowserFragment(raw) {
				return HTTPBehaviorActiveMarkup, ragel.TrackRaw
			}
			if hasNorm && pairedBrowserFragment(sc.NormBytes()) {
				return HTTPBehaviorActiveMarkup, ragel.TrackDecoded
			}
		}
		// Plain-text / raw upload bodies containing '=' (e.g. .user.ini or .htaccess directives)
		// can be sniffed into httpPair when Content-Type is not application/x-www-form-urlencoded.
		if f.loc == LocBody && !w.context.form && !m.broken && !m.overflow && !m.truncated && !m.identifier &&
			!m.filename && !m.literal && st.NullBytes == 0 && !st.HasFences && isFullFieldScan(raw, f, m, st) {
			if p := serverScriptProof(raw); p.family != "" {
				return p.behavior(), ragel.TrackRaw
			}
			if p := uploadConfigProof(raw); p.family != "" {
				return p.behavior(), ragel.TrackRaw
			}
		}
		return 0, 0
	}
	if f.loc == LocBody && m.container == httpOpaque && m.semanticValue() && !m.fileContent && !m.filename &&
		!m.literal && st.NullBytes == 0 && m.invalidEscapes == 0 && isFullFieldScan(raw, f, m, st) {
		if commandRecord(raw) {
			return HTTPBehaviorCommand, ragel.TrackRaw
		}
		if m.plainText && !st.HasFences {
			tb := trimScalar(raw)
			if len(tb) >= 6 && len(tb) <= 512 && findByte(tb, '\n') < 0 && findByte(tb, '\r') < 0 &&
				(completeLaunchBytes(tb) || (tb[0] == '-' && executionOption(tb)) || addressCommand(tb)) {
				return HTTPBehaviorCommand, ragel.TrackRaw
			}
		}
		if !st.HasFences && len(raw) <= maxNumericView && shiftedSQLDocument(raw, false) {
			return HTTPBehaviorSQL, ragel.TrackDecoded
		}
	}
	if f.loc == LocBody && (m.container == httpOpaque || m.container == httpMultipart && m.fileContent && !m.pagePart) &&
		m.semanticValue() && !m.filename && !m.literal && !m.benignSerialized &&
		st.NullBytes == 0 && !st.HasFences && (m.invalidEscapes == 0 || st.URLEncBytes == 0) && isFullFieldScan(raw, f, m, st) {
		if p := serverScriptProofMasked(raw, &st.RawByteMask); p.family != "" {
			return p.behavior(), ragel.TrackRaw
		}
		if p := uploadConfigMasked(raw, &st.RawByteMask); p.family != "" {
			return p.behavior(), ragel.TrackRaw
		}
		if m.container == httpOpaque {
			if m.plainText && !m.markdown {
				if p := resourcePathProof(raw); p.family != "" {
					return p.behavior(), ragel.TrackRaw
				}
			}
			if role, _ := scalarTemplate(raw); role != "" {
				return HTTPBehaviorTemplateProbe, ragel.TrackRaw
			}
			if p := objectTemplateScalarProof(raw); p.family != "" {
				return p.behavior(), ragel.TrackRaw
			}
			if !m.markdown && !m.fileContent && len(raw) <= 3*maxProofBytes {
				if p := embeddedHTTPProtocolOrHeaderProof(raw); p.family != "" {
					return p.behavior(), ragel.TrackRaw
				}
				if trRaw := trimScalar(raw); len(trRaw) >= 8 && len(trRaw) <= maxProofBytes && trRaw[0] == '{' {
					if p := structuredArgument(trRaw); p.family != "" {
						return p.behavior(), ragel.TrackRaw
					}
				}
			}
		}
	}
	if f.loc == LocBody && (m.container == httpOpaque || m.container == httpMultipart && m.fileContent && !m.pagePart) &&
		m.semanticValue() && !m.filename && !m.literal && !m.benignSerialized &&
		st.NullBytes != 0 && !st.HasFences && isFullFieldScan(raw, f, m, st) {
		if p := archiveStructuralProof(raw); p.family != "" {
			return p.behavior(), ragel.TrackRaw
		}
	}
	if len(raw) < 3 || !wholeScalarField(raw, f, m, st) {
		if len(raw) > maxProofBytes && len(raw) <= 24576 && m.semanticValue() && !m.filename && !m.fileContent &&
			!m.literal && !m.truncated && !m.overflow && m.invalidEscapes == 0 && !st.HasFences &&
			w.frame.batch.stats.Issues&HTTPJSONDepthLimit == 0 {
			isURL := (f.loc == LocQuery || f.loc == LocBody && m.container == httpForm) && len(raw) == len(f.value)
			isJSON := f.loc == LocBody && m.container == httpJSON && len(f.value) > 0 && len(f.value) <= len(raw)
			if isURL || isJSON {
				if jp := largeEncodedJSONStructuralProof(raw, isURL); jp.family != "" {
					return jp.behavior(), ragel.TrackDecoded
				}
			}
		}
		return 0, 0
	}
	// A percent may be literal syntax in a JSON string or text part.
	// Only the complete local grammar can account for it. Do not use
	// the URL-decoded track for a percent-delimited variable reference.
	textPart := f.loc == LocBody && (m.container == httpJSON || m.container == httpMultipart)
	if !m.literal && st.NullBytes == 0 && !st.HasFences {
		if m.invalidEscapes == 0 || textPart && st.URLEncBytes == 0 {
			if tr, role := templateOperationTrack(sc, &w.engine.flags); role != "" {
				return HTTPBehaviorTemplateProbe, tr
			}
		}
		if textPart {
			if sc.TrackHasFlag(ragel.TrackRaw, w.engine.flags.nativeBinding) {
				return HTTPBehaviorCommand, ragel.TrackRaw
			}
			if m.container == httpJSON && (m.invalidEscapes != 0 || !commandView(f, m, st)) &&
				!w.legacyJSONStrings && st.Backslashes != 0 && len(raw) <= maxProofBytes &&
				(maskHas(&st.RawByteMask, '%') || maskHas(&st.RawByteMask, '!') || st.HexUniEsc != 0) {
				var buf [maxProofBytes]byte
				if b, ok := decodeJSONField(raw, buf[:0], false); ok && nativeBinding(trimScalar(b)) {
					return HTTPBehaviorCommand, ragel.TrackDecoded
				}
			}
		}
	}
	if m.invalidEscapes != 0 {
		if textPart && !m.literal && !st.HasFences {
			if (m.container == httpJSON || st.URLEncBytes == 0) && st.NullBytes == 0 {
				if p := serverScriptProofMasked(raw, &st.RawByteMask); p.family != "" {
					return p.behavior(), ragel.TrackRaw
				}
				if st.URLEncBytes == 0 {
					if p := uploadConfigMasked(raw, &st.RawByteMask); p.family != "" {
						return p.behavior(), ragel.TrackRaw
					}
					if p := uploadPartExcerptProofMasked(raw, &st.RawByteMask); p.family != "" {
						return p.behavior(), ragel.TrackRaw
					}
				}
				if p := objectTemplateScalarProofMasked(raw, &st.RawByteMask); p.family != "" {
					return p.behavior(), ragel.TrackRaw
				}
			}
			if m.container == httpJSON && !w.legacyJSONStrings && len(raw) <= 2*maxProofBytes {
				if maskHas(&st.RawByteMask, '\\') {
					var buf [2 * maxProofBytes]byte
					b, ok := decodeJSONField(raw, buf[:0], false)
					strictJSON := ok
					if !ok {
						b, ok = decodeJSONKeepUploadEscapes(raw, buf[:0])
					}
					if ok {
						bMask := computeBytePresenceMask(b)
						if p := serverScriptProofMasked(b, &bMask); p.family != "" {
							return p.behavior(), ragel.TrackDecoded
						}
						if p := uploadConfigMasked(b, &bMask); p.family != "" {
							return p.behavior(), ragel.TrackDecoded
						}
						if p := uploadPartExcerptProofMasked(b, &bMask); p.family != "" {
							return p.behavior(), ragel.TrackDecoded
						}
						if len(b) <= 512 {
							if p := uploadFilenameMasked(b, false, &bMask); p.family != "" {
								return p.behavior(), ragel.TrackDecoded
							}
						}
						if strictJSON {
							if p := objectTemplateScalarProofMasked(b, &bMask); p.family != "" {
								return p.behavior(), ragel.TrackDecoded
							}
							if len(raw) <= maxProofBytes {
								if p := escapedJSONProofDecoded(raw, b, &bMask); p.family != "" {
									return p.behavior(), ragel.TrackDecoded
								}
							}
						}
					} else if len(raw) <= maxProofBytes {
						if p := escapedJSONProof(raw); p.family != "" {
							return p.behavior(), ragel.TrackDecoded
						}
					}
				} else if st.NullBytes == 0 {
					if p := uploadConfigMasked(raw, &st.RawByteMask); p.family != "" {
						return p.behavior(), ragel.TrackRaw
					}
					if p := uploadPartExcerptProofMasked(raw, &st.RawByteMask); p.family != "" {
						return p.behavior(), ragel.TrackRaw
					}
				}
			}
		}
		return 0, 0
	}
	if !m.literal && st.NullBytes == 0 && !st.HasFences {
		if tr, role := assemblyTrack(sc, &w.engine.flags); role != "" && (tr == ragel.TrackRaw || commandView(f, m, st)) {
			return HTTPBehaviorCommand, tr
		}
		if tr, ok := headerTransitionTrack(sc, &w.engine.flags); ok {
			return HTTPBehaviorHeaderBoundary, tr
		}
	}
	// A finished command has already been verified on one entire
	// track. It does not require a second, unrelated obfuscation cue.
	id := w.engine.regs.scalarLaunch
	if sc.TrackReg(ragel.TrackRaw, id) != 0 {
		return HTTPBehaviorCommand, ragel.TrackRaw
	}
	if hasNorm && sc.TrackReg(ragel.TrackDecoded, id) != 0 && commandView(f, m, st) {
		return HTTPBehaviorCommand, ragel.TrackDecoded
	}
	if st.NullBytes != 0 {
		if !m.literal {
			if p := utf16XMLDTDProof(raw); p.family != "" {
				return p.behavior(), ragel.TrackDecoded
			}
			if p := binaryNulDeserProof(raw); p.family != "" {
				return p.behavior(), ragel.TrackRaw
			}
			if p := uploadFilenameProof(raw, false); p.family != "" {
				return p.behavior(), ragel.TrackDecoded
			}
			if st.RawByteMask[0]&1 == 0 {
				if p := percentNulSQLProof(raw, f.loc == LocQuery || m.container == httpForm); p.family != "" {
					return p.behavior(), ragel.TrackDecoded
				}
				if p := resourcePathProof(raw); p.family != "" {
					return p.behavior(), ragel.TrackDecoded
				}
				if p := jsonParserDifferential(raw, true); p.family != "" {
					return p.behavior(), ragel.TrackDecoded
				}
				if p := hppScalarProof(raw); p.family != "" {
					return p.behavior(), ragel.TrackDecoded
				}
				if (f.loc == LocQuery || m.container == httpForm) && st.URLEncBytes != 0 && len(raw) <= 3*maxProofBytes {
					var ubuf [3 * maxProofBytes]byte
					if dec, ok := singlePercentDecodeKeepNul(raw, true, ubuf[:0]); ok {
						if len(dec) <= maxProofBytes {
							if p := resourcePathProof(dec); p.family != "" {
								return p.behavior(), ragel.TrackDecoded
							}
						}
						if p := hppScalarProof(dec); p.family != "" {
							return p.behavior(), ragel.TrackDecoded
						}
						if p := jsonParserDifferential(dec, true); p.family != "" {
							return p.behavior(), ragel.TrackDecoded
						}
					}
				}
			}
			if m.container == httpJSON && maskHas(&st.RawByteMask, '\\') && len(raw) <= 2*maxProofBytes {
				if st.RawByteMask[0]&1 == 0 && !maskHas(&st.RawByteMask, '\n') && !maskHas(&st.RawByteMask, '\r') &&
					jsonLeadingNulFilterToken(raw) {
					return HTTPBehaviorQueryOperator, ragel.TrackDecoded
				}
				var jbuf [2 * maxProofBytes]byte
				if dec, ok := decodeJSONKeepUploadEscapes(raw, jbuf[:0]); ok {
					if p := binaryNulDeserProof(dec); p.family != "" {
						return p.behavior(), ragel.TrackDecoded
					}
					if p := uploadPartExcerptProof(dec); p.family != "" {
						return p.behavior(), ragel.TrackDecoded
					}
					if p := requestRecordProof(dec); p.family != "" {
						return p.behavior(), ragel.TrackDecoded
					}
					if p := jsonParserDifferential(dec, true); p.family != "" {
						return p.behavior(), ragel.TrackDecoded
					}
					if p := hppScalarProof(dec); p.family != "" {
						return p.behavior(), ragel.TrackDecoded
					}
				}
			}
		}
		return 0, 0
	}
	if !m.literal && sc.TrackHasFlag(ragel.TrackRaw, w.engine.flags.interruptedClause) {
		if sc.TrackHasFlag(ragel.TrackRaw, w.engine.flags.encodedPredicate) {
			return HTTPBehaviorSQL, ragel.TrackDecoded
		}
		return HTTPBehaviorSQL, ragel.TrackRaw
	}
	if !m.literal && hasNorm && sc.TrackHasFlag(ragel.TrackDecoded, w.engine.flags.interruptedClause) {
		return HTTPBehaviorSQL, ragel.TrackDecoded
	}
	if len(raw) >= 256 && interruptedFieldMask(&st.RawByteMask) {
		if p, _, _ := fieldInterruption(raw); p.family != "" {
			return p.behavior(), ragel.TrackRaw
		}
	}
	if !m.literal && len(raw) >= 256 && (st.URLEncBytes > 0 || m.container == httpJSON && maskHas(&st.RawByteMask, '\\')) {
		if pbeh := paddedTailBehavior(raw, f, m); pbeh != 0 {
			return pbeh, ragel.TrackDecoded
		}
	}
	// URL encoding and an escaped JSON token are separate grammars.
	// The flattened search track has lost which escape was in the key.
	// Replay only the transport layer, retaining escapes for the reader.
	if !m.literal && st.URLEncBytes > 0 && hasNorm && (f.loc == LocQuery || m.container == httpForm) &&
		(st.HexUniEsc != 0 && maskHas(&st.NormByteMask, '{') ||
			st.CommentHits != 0 && maskHas(&st.NormByteMask, '{') ||
			maskHas(&st.NormByteMask, '\n') && maskHas(&st.NormByteMask, '|')) && len(raw) <= 3*maxProofBytes {
		var buf [3 * maxProofBytes]byte
		if b, ok := singlePercentDecodeUTF8(raw, true, buf[:0]); ok {
			if p := structuredArgument(trimScalar(b)); p.family != "" {
				return p.behavior(), ragel.TrackDecoded
			}
			if p := jsonParserDifferential(trimScalar(b), true); p.family != "" {
				return p.behavior(), ragel.TrackDecoded
			}
			// An option's case can select a different output stream.
			if st.NestedLayers <= 1 && commandRecord(b) {
				return HTTPBehaviorCommand, ragel.TrackDecoded
			}
		}
	}
	// A form escape followed by glyph folding (or a shell's own
	// quoted escape) is not a second URL layer. Recover just the
	// original field spelling and require a complete operation.
	if !m.literal && (f.loc == LocQuery || m.container == httpForm) && st.URLEncBytes != 0 && st.NestedLayers > 1 &&
		len(raw) <= 3*maxNumericView {
		var buf [3 * maxNumericView]byte
		if b, ok := singlePercentDecodeUTF8(raw, true, buf[:0]); ok {
			// Removing a directional mark on the search track counts as
			// another transformation. Preserve actual line boundaries in
			// the original field and require a complete instruction there.
			if quotedProgramBytes(b) || transferReceiver(b) ||
				!st.HasFences && maskHas(&st.NormByteMask, '\n') && !hasPercentHexEscape(b) && commandRecord(b) {
				return HTTPBehaviorCommand, ragel.TrackDecoded
			}
			if role, _ := scalarTemplate(b); role != "" {
				return HTTPBehaviorTemplateProbe, ragel.TrackDecoded
			}
			if fp := foldedScalarProof(b); fp.family != "" {
				return fp.behavior(), ragel.TrackDecoded
			}
			if op := objectTemplateScalarProof(b); op.family != "" {
				return op.behavior(), ragel.TrackDecoded
			}
		}
		if hasNorm && st.NestedLayers >= 3 && maskHas(&st.NormByteMask, '%') && len(sc.NormBytes()) <= maxNumericView {
			var decBuf [maxNumericView]byte
			if dec, ok := singlePercentDecodeUTF8(sc.NormBytes(), false, decBuf[:0]); ok && len(dec) < len(sc.NormBytes()) {
				if dp := proveScalar(dec); dp.family != "" {
					return dp.behavior(), ragel.TrackDecoded
				}
				if inlineBrowserAction(dec) {
					return HTTPBehaviorActiveMarkup, ragel.TrackDecoded
				}
			}
		}
	}
	p, tr := scalarTrackProof(raw, sc, f.loc == LocQuery || m.container == httpForm)
	if p.family == "" && m.container == httpJSON && !m.literal && !w.legacyJSONStrings {
		if maskHas(&st.RawByteMask, '\\') {
			p, tr = escapedJSONProof(raw), ragel.TrackDecoded
			if p.family == "" && len(raw) > maxProofBytes && len(raw) <= 24576 {
				p, tr = largeEncodedJSONStructuralProof(raw, false), ragel.TrackDecoded
			}
		} else if st.RawByteMask[0]&(1<<'%'|1<<'$'|1<<'\r'|1<<'\n') != 0 || st.HighBytes != 0 {
			if cp := encodedCRLFTracks(raw, nil, true, &st.RawByteMask, nil); cp.family != "" {
				p, tr = cp, ragel.TrackDecoded
			} else if maskHas(&st.RawByteMask, '%') && len(raw) <= maxProofBytes {
				if hp := hppNamedScalarProof([]byte(f.name), raw); hp.family != "" {
					p, tr = hp, ragel.TrackDecoded
				}
			}
		}
	}
	if p.family == "" && st.URLEncBytes != 0 && (f.loc == LocQuery || m.container == httpForm) && !m.literal {
		p, tr = encodedParameterProof(raw, st), ragel.TrackDecoded
		if p.family == "" && len(raw) > maxProofBytes && len(raw) <= 24576 {
			p, tr = largeEncodedJSONStructuralProof(raw, true), ragel.TrackDecoded
		}
	}
	if p.family == "" && f.loc == LocBody && w.budget.fold.original != nil && !m.literal {
		fold := &w.budget.fold
		field := locateField(fold.entity, raw, &f, m)
		span := fold.wireWindow(field.Start, field.End, fold.base+len(fold.original))
		if span.End-span.Start > len(raw) && uint64(span.End) <= uint64(^uint32(0)) {
			orig := fold.original[span.Start-fold.base : span.End-fold.base]
			if foldedSQLRole(orig) != noSQLRole {
				p, tr = scalarProof{ClassSQLi, "obscured_query"}, ragel.TrackDecoded
			}
		}
	}
	if p.family == ClassCMDi && tr == ragel.TrackDecoded && !commandView(f, m, st) {
		if !m.literal && (f.loc == LocQuery || m.container == httpForm) && st.URLEncBytes > 0 && st.NestedLayers <= 3 && p.chain == "encoded_command" {
			return HTTPBehaviorCommand, tr
		}
		if !m.literal && (f.loc == LocQuery || m.container == httpForm) && st.NestedLayers == 2 && st.URLEncBytes > 0 && !st.QueryPlusDecoded &&
			p.chain == "shell_command" && interruptedOperation(sc.NormBytes()) {
			return HTTPBehaviorCommand, tr
		}
		return 0, 0
	}
	if p.family == ClassJSONParser && w.frame.batch.stats.Issues&HTTPJSONDepthLimit != 0 {
		return 0, 0
	}
	return p.behavior(), tr
}

// The prefix is a continuous run of unescaped identifier bytes. Retain
// the complete suffix after its first delimiter, including option case.
// A partial view cannot establish an operation. Never treat a literal
// plus in JSON as a form space, or peel an arbitrary number of layers.
func paddedTailBehavior(raw []byte, f httpParamRef, m *httpFieldMeta) HTTPBehavior {
	const tailMax = 3 * maxProofBytes
	i, padded := fieldPrefix(raw)
	if !padded || len(raw)-i > tailMax {
		return 0
	}
	var buf [tailMax]byte
	var b []byte
	var ok bool
	switch {
	case f.loc == LocQuery || m.container == httpForm:
		b, ok = singlePercentDecodeUTF8(raw[i:], true, buf[:0])
	case m.container == httpJSON:
		b, ok = decodeJSONField(raw[i:], buf[:0], false)
	}
	if !ok || len(b) < 3 || len(b) >= len(raw)-i || findByte(b, 0) >= 0 {
		return 0
	}
	if b[0] == ';' || b[0] == '|' || b[0] == '&' {
		if interruptedOperation(b) || transferReceiver(b) {
			return HTTPBehaviorCommand
		}
		return 0
	}
	if role, _ := scalarTemplate(b); role != "" {
		return HTTPBehaviorTemplateProbe
	}
	b = trimScalar(b)
	if len(b) > 0 && b[0] == ';' && transferReceiver(b) {
		return HTTPBehaviorCommand
	}
	return 0
}

// A normalized command may only take its argument boundaries from the
// enclosing transport. In particular, a literal plus in a cookie is
// not a form space, and percent escapes inside JSON are string content.
func commandView(f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats) bool {
	if st.NestedLayers > 1 || st.NullBytes != 0 {
		return false
	}
	if f.loc == LocQuery || f.loc == LocBody && m.container == httpForm {
		return true
	}
	return !st.QueryPlusDecoded && (st.URLEncBytes == 0 || f.loc == LocCookie)
}

func pairedBrowserFragment(b []byte) bool {
	return len(b) >= 8 && len(b) <= maxProofBytes && (b[0] == '<' || b[0] == '?') && browserScalar(b) != ""
}

// Transport normalization can fold the case of a Base64 alphabet.
// Recover its original spelling only for one full query/form field.
func encodedParameterProof(raw []byte, st *ragel.StreamStats) scalarProof {
	if encodedBrowserDocument(raw, true) {
		return scalarProof{ClassXSS, "encoded_document"}
	}
	if shiftedSQLDocument(raw, true) {
		return scalarProof{ClassSQLi, "encoded_statement"}
	}
	if len(raw) < 8 || len(raw) > 3*maxNumericView || nonTokenURLLayer(raw, st) {
		return scalarProof{}
	}
	noPlus := st.BytesTotal == len(raw) && !maskHas(&st.RawByteMask, '+') || st.BytesTotal != len(raw) && findByte(raw, '+') < 0
	if noPlus && len(raw) <= 3*344 {
		var dst [344]byte
		if n, _, ok := decodePercentIntoMasked(raw, dst[:]); ok && n < len(raw) {
			if p := encodedScalar(dst[:n]); p.family != "" {
				return p
			}
			if p := objectTemplateScalarProof(dst[:n]); p.family != "" {
				return p
			}
		}
	}
	// Bounded second/third-layer URL decoding only when `%25` double-escaped delimiters remain
	if containsMIMEFoldASCII(raw, "%25") {
		var d1 [3 * maxNumericView]byte
		if b1, ok := singlePercentDecodeUTF8(raw, true, d1[:0]); ok && len(b1) < len(raw) && findByte(b1, '%') >= 0 {
			if p := objectTemplateScalarProof(b1); p.family != "" {
				return p
			}
			var d2 [2 * maxNumericView]byte
			if b2, ok2 := singlePercentDecodeUTF8(b1, true, d2[:0]); ok2 && len(b2) < len(b1) {
				if role, _ := scalarTemplate(b2); role != "" {
					return scalarProof{ClassSSTI, role}
				}
				if p := objectTemplateScalarProof(b2); p.family != "" {
					return p
				}
				if findByte(b2, '%') >= 0 {
					var d3 [maxNumericView]byte
					if b3, ok3 := singlePercentDecodeUTF8(b2, true, d3[:0]); ok3 && len(b3) < len(b2) {
						if cm, _ := inspectDeserializationAndClassical(b3, "", false); cm.serialized != 0 {
							return scalarProof{ClassDeserialization, "triple_url_encoded_serialized_object"}
						}
						if p := objectTemplateScalarProof(b3); p.family != "" {
							return p
						}
					}
				}
			}
		}
	}
	return scalarProof{}
}

func jsonLeadingNulFilterToken(raw []byte) bool {
	if len(raw) < 7 || len(raw) > 72 || !sliceHasPrefixASCII(raw, `\u0000`) {
		return false
	}
	tail := raw[6:]
	for _, c := range tail {
		if !sqlNameByte(c) && c != '*' && c != '(' && c != ')' && c != '=' && c != '|' && c != '&' && c != '-' {
			return false
		}
	}
	return true
}

func escapedJSONProof(raw []byte) scalarProof {
	if len(raw) < 4 || len(raw) > maxProofBytes {
		return scalarProof{}
	}
	var buf [maxProofBytes]byte
	b, ok := decodeJSONField(raw, buf[:0], false)
	if !ok || len(b) >= len(raw) {
		return scalarProof{}
	}
	bMask := computeBytePresenceMask(b)
	return escapedJSONProofDecoded(raw, b, &bMask)
}

func escapedJSONProofDecoded(raw, b []byte, bMask *[4]uint64) scalarProof {
	if len(b) >= len(raw) {
		return scalarProof{}
	}
	if maskHas(bMask, 0) {
		if np := binaryNulDeserProof(b); np.family != "" {
			return np
		}
	}
	if role := assembledProgram(trimScalar(b)); role != "" {
		return scalarProof{ClassCMDi, role}
	}
	if (bMask[0]&(1<<'\n'|1<<'\r') != 0 || bMask[2]|bMask[3] != 0) && headerTransition(b) {
		return scalarProof{ClassCRLF, "scalar_header_transition"}
	}
	if cp := encodedCRLFScalarProof(raw, b, true); cp.family != "" {
		return cp
	}
	if role, _ := scalarTemplate(b); role != "" {
		return scalarProof{ClassSSTI, role}
	}
	if completeLaunchBytes(b) {
		return scalarProof{ClassCMDi, "inline_process"}
	}
	if p := proveScalarMasked(b, bMask); p.family != "" {
		return p
	}
	if bMask[2]|bMask[3] != 0 || maskHas(bMask, '\r') {
		if p := foldedScalarProof(b); p.family != "" {
			return p
		}
	}
	// JSON strings can carry literal hex escapes. Interpret at most
	// one such layer and only for a complete positive grammar.
	hiddenKeyword := false
	if maskHas(bMask, '\\') {
		p := trimScalar(b)
		startsWithEscape := len(p) > 0 && p[0] == '\\'
		n := foldUnicodeHexEscapes(p, p)
		// Only an altered first token can establish an obscured
		// statement. Escapes confined to a column name do not.
		hiddenKeyword = startsWithEscape && n < len(p) && isASCIIAlphaByte(p[0])
		b = p[:n]
		if n < len(p) {
			if np := binaryNulDeserProof(b); np.family != "" {
				return np
			}
			if cm, okCm := inspectDeserializationAndClassical(b, "", false); okCm && cm.isThreat && cm.family != "" {
				return scalarProof{cm.family, cm.chain}
			} else if startsWithEscape && cm.serialized != 0 {
				return scalarProof{ClassDeserialization, "escaped_serialized_object"}
			}
			if op := objectTemplateScalarProof(b); op.family != "" {
				return op
			}
		}
		if n < len(p) && findByte(b, 0) < 0 {
			if role, _ := scalarTemplate(b); role != "" {
				return scalarProof{ClassSSTI, role}
			}
			if completeLaunchBytes(b) {
				return scalarProof{ClassCMDi, "inline_process"}
			}
			if v := proveScalar(b); v.family != "" {
				return v
			}
			if v := foldedScalarProof(b); v.family != "" {
				return v
			}
			switch matchPeeledHighCertaintyExploit(b) {
			case HTTPBehaviorActiveMarkup:
				return scalarProof{ClassXSS, "encoded_markup"}
			case HTTPBehaviorSQL:
				return scalarProof{ClassSQLi, "encoded_statement"}
			case HTTPBehaviorCommand:
				return scalarProof{ClassCMDi, "encoded_command"}
			}
		}
	}
	if transportedSQL(b, hiddenKeyword) {
		return scalarProof{ClassSQLi, "sql_fragment"}
	}
	return scalarProof{}
}

// Shared by complete scalar productions. A filename, a fragment from an
// ambiguous pair or a file upload is never an independent text argument.
func wholeHTTPArgument(raw []byte, f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats) bool {
	return m.invalidEscapes == 0 && wholeScalarField(raw, f, m, st)
}

func wholeScalarField(raw []byte, f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats) bool {
	if !m.semanticValue() || m.filename || m.fileContent || !isFullFieldScan(raw, f, m, st) {
		return false
	}
	switch f.loc {
	case LocQuery, LocCookie, LocHeader:
		return true
	case LocBody:
		return m.container == httpForm || m.container == httpJSON || m.container == httpMultipart
	}
	return false
}

func isExtractedProtocolLeafField(name string) bool {
	return len(name) > 4 && ((name[0] == 'x' && name[1] == 'm' && name[2] == 'l' && name[3] == '@') ||
		(name[0] == 'g' && name[1] == 'q' && name[2] == 'l' && name[3] == '@') ||
		(name[0] == 'h' && name[1] == 'p' && name[2] == 'p' && name[3] == '@') ||
		(len(name) > 6 && name[:6] == "proto@"))
}

func fieldBehavior(sc *ragel.Scratch, e *payloadRulesEngine, v *PVec2x, tr ragel.TrackKind, mask *[4]uint64, data []byte, loc ParamLocation, fieldName string, meta *httpFieldMeta) HTTPBehavior {
	n := len(data)
	container := meta.container
	extractedLeaf := loc == LocBody && isExtractedProtocolLeafField(fieldName)
	flag := func(id ragel.FlagID) bool { return sc.TrackHasFlag(tr, id) }
	hit := func(id ragel.ChainID) bool { return sc.TrackUnfencedHits(tr, id) > 0 }
	has := func(b byte) bool { return mask[b>>6]&(1<<(b&63)) != 0 }
	f, id := &e.flags, &e.ids
	scalar := loc != LocBody || container == httpJSON || container == httpForm || container == httpMultipart ||
		extractedLeaf || (container == httpRPC && mask[0]&0xffffffff == 0)
	if scalar && flag(f.maskedSystemPath) {
		return HTTPBehaviorSystemPath
	}
	if has('.') && flag(f.callbackEndpoint) && (loc != LocBody || n <= 2048) {
		return HTTPBehaviorCallback
	}
	if scalar && tr == ragel.TrackRaw && n > 0 && data[0] == '<' && !meta.truncated && !meta.broken && !meta.overflow &&
		!meta.filename && !meta.conflict && v[DimPrimXSSTagDOM] >= .8 && behaviorScalar(v) && scriptElementEnd(sc, e, data) != 0 {
		return HTTPBehaviorActiveMarkup
	}
	if loc == LocPath && fieldName == "_uri_path" && tr == ragel.TrackRaw && has('*') && n <= maxNumericView &&
		!meta.truncated && !meta.overflow && !meta.broken && commentSQLPath.Match(data) {
		return HTTPBehaviorSQL
	}
	if loc == LocPath && has('+') && flag(f.pathProjection) {
		return HTTPBehaviorSQL
	}
	// A completed statement is not a partial lexical signal. Its
	// prefix and suffix have already been bounded on the same track.
	if scalar && (flag(f.sqlFragment) || flag(f.encodedPredicate) && (flag(f.numericPredicate) || flag(f.numericOrdinals))) && (n > 2048 || loc == LocHeader || container == httpMultipart) &&
		loc != LocPath && meta.component == httpValueOnly && !meta.filename && !meta.fileContent &&
		!meta.truncated && !meta.conflict && !meta.broken && !meta.overflow && meta.invalidEscapes == 0 &&
		sc.TrackTotalFenceToggles(tr) == 0 && behaviorScalar(v) && !flag(f.leadingComment) {
		return HTTPBehaviorSQL
	}
	// Weak lexical signals are common in embedded documents. Restrict
	// syntax combinations to bounded scalar regions.
	if n > 2048 || !scalar {
		return 0
	}
	// These relations need a whole argument. Never infer its start and end
	// from different fields or from different decoding tracks.
	if (loc == LocQuery || loc == LocCookie || container == httpForm || container == httpJSON || extractedLeaf) &&
		meta.component == httpValueOnly && !meta.truncated && !meta.broken && !meta.overflow && !meta.filename &&
		sc.TrackTotalFenceToggles(tr) == 0 {
		if (flag(f.boundComparison) || !meta.conflict && (flag(f.numericPredicate) || flag(f.numericOrdinals) || flag(f.scalarSubquery) || flag(f.sqlFragment)) ||
			flag(f.pathProjection) && has('+')) && behaviorScalar(v) && !flag(f.leadingComment) {
			return HTTPBehaviorSQL
		}
		if flag(f.boundListing) {
			return HTTPBehaviorCommand
		}
		if has('<') && (has('[') && packedScript(sc, e, tr, data) ||
			n <= 256 && has('>') && hit(id.xssDirectCall) && attributeCall(sc, e, tr)) {
			return HTTPBehaviorActiveMarkup
		}
		if flag(f.highRiskFile) && boundPathTarget(sc, e, tr, n) {
			return HTTPBehaviorSystemPath
		}
	}
	if loc == LocPath && (flag(f.pathDelay) || flag(f.pathPredicate)) && !has('/') &&
		sc.TrackTotalFenceToggles(tr) == 0 && behaviorScalar(v) {
		if flag(f.pathDelay) {
			return HTTPBehaviorCommand
		}
		if !flag(f.standaloneSQL) && !flag(f.leadingComment) && !hit(id.sqlSelectFrom) && !has('\n') && !has('\r') {
			return HTTPBehaviorSQL
		}
	}
	if has('=') && has(':') && (has('(') || has('.')) && behaviorScalar(v) {
		if _, end := activeAttribute(sc, e, tr); end != 0 {
			return HTTPBehaviorActiveMarkup
		}
	}
	quote := has('\'') || has('"')
	if flag(f.computedOutput) && v[Dim2xSuppressSourceCode] == 0 &&
		v[Dim2xSuppressMinifiedJS] == 0 && v[Dim2xSuppressArticleHTML] == 0 {
		return HTTPBehaviorCommand
	}
	if (has('|') || has('&') || has(';')) && hit(id.cmdShellExec) {
		// Resolve repeated pipelines with both quote styles on this track.
		// A lone separator or a command-shaped metadata key is insufficient.
		repeated := sc.TrackUnfencedHits(tr, id.cmdShellExec) >= 2
		// A plus inferred as whitespace in a path needs the stronger
		// segment proof above. Preserve explicitly encoded command gaps.
		explicit := tr == ragel.TrackDecoded && loc == LocPath && !sc.Stats.QueryPlusDecoded
		if has('`') && hit(id.cmdSubshell) ||
			repeated && flag(f.pipeCommand) && has('|') && has('\'') && has('"') ||
			extractedLeaf && repeated && hit(id.cmdUnixDirect) && (flag(f.highRiskFile) || has('"') || has('\'')) ||
			flag(f.shellDelay) && (repeated || explicit) ||
			loc == LocHeader && has('{') && has('}') && has('(') && has(')') && hit(id.cmdUnixDirect) {
			return HTTPBehaviorCommand
		}
	}
	// Punctuation-only evidence needs a textual scalar. In compressed
	// binary data these unrelated symbols often co-occur by chance.
	if n <= 512 && !has(0) && (container != httpMultipart || mask[0]&0xffffffff == 0) && has('`') && has('\'') && has('"') && has('$') && (has('%') || has('\\')) && has('{') && !has('}') && flag(f.unclosedDoubleBrace) {
		return HTTPBehaviorTemplateProbe
	}
	if has('<') && has('>') && quote && flag(f.xxeActive) && flag(f.urlAuthCue) && (has('!') || has(':')) {
		return HTTPBehaviorExternalEntity
	}
	// An interrupted scalar followed by a complete predicate and a
	// comment is independently useful even if the numeric constants
	// do not occur in the legacy tautology dictionary.
	if quote && flag(f.quotedComparison) && !flag(f.standaloneSQL) && !flag(f.leadingComment) &&
		!hit(id.sqlSelectFrom) && !has('\n') && !has('\r') && sc.TrackTotalFenceToggles(tr) == 0 &&
		v[Dim2xSuppressSourceCode] == 0 && v[Dim2xSuppressArticleHTML] == 0 && v[Dim2xSuppressMinifiedJS] == 0 {
		return HTTPBehaviorSQL
	}
	// Document and source-code suppressors run during the same payload
	// pass. Do not restore a lexical SQL match they have discounted.
	if max(v[DimPrimSQLDML], v[DimPrimSQLFunc], v[DimPrimTautology]) < minHTTPValueRisk {
		return 0
	}
	customHeader := loc == LocHeader && !reservedHTTPKey([]byte(fieldName))
	isBenignStandaloneORM := func() bool {
		hasStandalone := flag(f.standaloneSQL) || (sc.Stats.HasDecoded && sc.TrackHasFlag(ragel.TrackDecoded, f.standaloneSQL)) ||
			hasWrappedMapperOrPingSQLPrefix(data) ||
			(sc.Stats.HasDecoded && !meta.truncated && sc.Stats.NormLen > 0 && hasWrappedMapperOrPingSQLPrefix(sc.NormBytes()))
		if !(loc == LocBody || loc == LocQuery || loc == LocCookie || customHeader) || !hasStandalone ||
			flag(f.hardSQLUnionNull) || flag(f.doubleDash) || hit(id.sqlTimeBlind) {
			return false
		}
		if tr == ragel.TrackRaw && sc.Stats.HasDecoded && (sc.Stats.HTMLEntCount == 0 || sc.Stats.URLEncBytes > 0) && !meta.truncated && sc.Stats.NormLen > 0 &&
			(container != httpJSON || sc.Stats.URLEncBytes > 0) {
			return isVerifiedORMQueryBytes(sc.NormBytes())
		}
		return isVerifiedORMQueryView(data, container == httpJSON)
	}
	if hit(id.sqlUnionCore) && (hit(id.sqlUnionFrom) || flag(f.hardSQLUnionNull) || flag(f.doubleDash) || quote && has(',')) {
		if !isBenignStandaloneORM() && !isBenignSearchURLOrProseSQL(data) {
			return HTTPBehaviorSQL
		}
	}
	// A comment and a logical keyword can occur together in a pasted
	// migration, template or HTML comment. Only use this fallback for a
	// single-line comparison without statement or markup delimiters.
	compact := has(' ') && !has('\n') && !has('\r') && !has(';') && !has('<') && !has('>') && sc.TrackTotalFenceToggles(tr) == 0
	if quote && has('=') && (comparisonBoundary(sc, tr, id.sqlQuoteTaut, data) || comparisonBoundary(sc, tr, id.sqlBareTaut, data) ||
		compact && !flag(f.leadingComment) && flag(f.sqlCommentDash) && flag(f.sqlBoolOrSelectSpace)) {
		return HTTPBehaviorSQL
	}
	if (flag(f.hardSQLCore) || flag(f.hardSQLUnionNull)) &&
		(hit(id.sqlErrorSys) || hit(id.sqlTimeBlind) || hit(id.sqlSelectFrom)) &&
		(has(',') || has('=') || flag(f.doubleDash)) {
		if !isBenignStandaloneORM() && !isBenignSearchURLOrProseSQL(data) {
			return HTTPBehaviorSQL
		}
	}
	return 0
}

// Require the path chain to reach the sensitive target at the very end
// of this argument. A traversal on an unrelated path cannot corroborate it.
func boundPathTarget(sc *ragel.Scratch, e *payloadRulesEngine, tr ragel.TrackKind, n int) bool {
	file, ok := unfencedSpan(sc, tr, e.ids.pathSensitiveFile)
	if !ok || file.to != n {
		return false
	}
	span, ok := unfencedSpan(sc, tr, e.ids.pathDotDotMulti)
	if !ok || span.from >= file.from || span.to != file.to {
		return false
	}
	hop, ok := unfencedSpan(sc, tr, e.ids.pathDotDotSingle)
	// The last separator can be part of either token or both. Do not
	// inherit the wider chain gap here, even for a one-byte space.
	return ok && hop.from == span.from && (hop.to == file.from || hop.to == file.from+1)
}

// The compatibility dictionary includes three-byte equalities. A match
// such as 3=3 inside 173=325 is not a token-level comparison. Inspect only
// the reported end and the two neighboring bytes, never the field again.
func comparisonBoundary(sc *ragel.Scratch, tr ragel.TrackKind, id ragel.ChainID, data []byte) bool {
	switch sc.TrackUnfencedHits(tr, id) {
	case 0:
		return false
	case 1:
		_, end := sc.TrackUnfencedSpan(tr, id)
		i := int(end)
		if i >= 3 && i <= len(data) && data[i-2] == '=' && jsonDigit(data[i-3]) && jsonDigit(data[i-1]) {
			return (i == 3 || !jsonDigit(data[i-4])) && (i == len(data) || !jsonDigit(data[i]))
		}
	}
	return true
}
