//go:build minirehs_regions

package secvec

import (
	"math"
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

type fastFieldHook struct {
	ws              *HTTPRegionWorkspace
	plan            *payloadActions
	scalarVec       PVec2x
	zeroVec         PVec2x
	scalarSpecDirty bool
	zeroSpecDirty   bool
}

func (w *HTTPRegionWorkspace) attachFastFieldHook() {
	if w.trace != nil || w.wireTrace != nil || w.structure != nil || w.semantic != nil || w.probe != nil || w.values.snapshot {
		w.session.session.consumer.fast = fastFieldHook{}
		return
	}
	ap, err := httpPayloadActions()
	if err != nil || ap == nil {
		w.session.session.consumer.fast = fastFieldHook{}
		return
	}
	w.session.session.consumer.fast.ws = w
	w.session.session.consumer.fast.plan = ap
}

func (h *fastFieldHook) canDelayLiveSketch() bool {
	return h.ws != nil && h.ws.context.builder == nil && h.ws.context.route == nil && !h.ws.context.telemetry.active && h.ws.trace == nil && h.ws.wireTrace == nil
}

func (p *fieldProjection) FastFieldMode() bool {
	return p.fast.ws != nil && p.observePtr != nil && p.observe == nil && p.actions == nil && p.orderedSignal == nil && p.keep == nil && p.dst == nil
}

func clampRawSlice(rawReq []byte, start, end int) []byte {
	if start < 0 {
		start = 0
	}
	if end > len(rawReq) {
		end = len(rawReq)
	}
	if end < start {
		end = start
	}
	return rawReq[start:end]
}

func (p *fieldProjection) CommitWire(id ragel.FastFieldID, role ragel.Role, rawStart, rawEnd int, exact uint16, status ragel.GrammarStatus) {
	c := &p.coverage
	c.fields++
	c.status |= status
	c.unavailable++
	w := p.fast.ws
	st := &w.emitSt
	switch id.Part {
	case plans.FlowHeaderName:
		st.proto.observeHeaderName(id.PropRole, id.PropClass)
		raw := clampRawSlice(w.emitReq, rawStart, rawEnd)
		st.pendingHeader = unsafe.String(unsafe.SliceData(raw), len(raw))
		st.pendingHeaderPar = int(id.Parent)
	case plans.FlowMethod:
		st.proto.request.method = exactMethodClass(exact)
		if name := exactMethodName(exact); name != "" {
			st.proto.method = name
			st.method = name
		} else {
			st.proto.method = ""
			raw := clampRawSlice(w.emitReq, rawStart, rawEnd)
			st.method = unsafe.String(unsafe.SliceData(raw), len(raw))
		}
	case plans.FlowPartName:
		raw := clampRawSlice(w.emitReq, rawStart, rawEnd)
		st.pendingPart = unsafe.String(unsafe.SliceData(raw), len(raw))
	}
}

func (p *httpProtocolFacts) observeHeaderName(propRole ragel.Role, propClass ragel.Class) {
	p.request.headers++
	if propRole == 0 {
		return
	}
	switch propRole {
	case plans.HeaderContentLength:
		p.clCount++
		if p.clCount > 1 {
			p.smuggling |= HTTPSmuggleCLConflict
			p.framingConflict = true
		}
		if p.teCount > 0 {
			p.smuggling |= HTTPSmuggleCLTEDesync
			p.framingConflict = true
		}
	case plans.HeaderTransferEncoding:
		p.teCount++
		if p.teCount > 1 {
			p.smuggling |= HTTPSmuggleTEObfuscated
			p.framingConflict = true
		}
		if p.clCount > 0 {
			p.smuggling |= HTTPSmuggleCLTEDesync
			p.framingConflict = true
		}
	case plans.HeaderAuth, plans.HeaderAPIKey, plans.HeaderToken, plans.HeaderProxyAuth, plans.HeaderForwardedAuth:
		p.request.authorization = true
	case plans.HeaderCookie:
		p.request.cookie = true
	case plans.HeaderAcceptLanguage:
		p.request.language = true
	case plans.HeaderFetchMode, plans.HeaderBrowser:
		p.request.fetch = true
	case plans.HeaderSignature:
		p.request.signature = true
	case plans.HeaderRPC, plans.HeaderConnect:
		p.request.rpcMedia = true
	case plans.HeaderUserAgent:
		p.request.agent.present = true
	case plans.HeaderRoute:
		p.trust |= HTTPTrustRouteOverride
		p.request.anomaly = max(p.request.anomaly, 0.75)
	case plans.HeaderFramingAlias:
		p.smuggling |= HTTPSmuggleTEObfuscated
		p.request.anomaly = max(p.request.anomaly, 0.85)
	case plans.HeaderAdmin, plans.HeaderPrincipal:
		p.request.path.admin = true
		p.request.anomaly = max(p.request.anomaly, 0.65)
	case plans.HeaderResponseOnly, plans.HeaderIPAlias:
		p.request.anomaly = max(p.request.anomaly, 0.70)
	case plans.HeaderTrust:
		kind := plans.TrustHeaderKind(propClass & plans.HeaderTrustKindMask)
		switch kind {
		case plans.TrustHeaderRouteOverride:
			p.trust |= HTTPTrustRouteOverride
			p.request.anomaly = max(p.request.anomaly, 0.75)
		case plans.TrustHeaderForwardedHost:
			p.trust |= HTTPTrustHostAuthorityConflict
			p.request.anomaly = max(p.request.anomaly, 0.65)
		case plans.TrustHeaderMethodOverride:
			p.request.anomaly = max(p.request.anomaly, 0.55)
		case plans.TrustHeaderIPChain, plans.TrustHeaderSingleIP, plans.TrustHeaderBypassIP, plans.TrustHeaderForwarded7239:
			p.ipTrustCount++
			if p.ipTrustCount > 1 {
				p.trust |= HTTPTrustMultiHeaderConflict
			}
			p.request.anomaly = max(p.request.anomaly, 0.45)
		}
	}
}

func exactProtocolToken(part ragel.FlowPart, tok uint16) int {
	if tok != 0 && (part == plans.FlowCookieValue || part == plans.FlowHeaderValue) {
		if _, found := protocolEntry(int(tok)); found {
			return int(tok)
		}
	}
	return 0
}

func (p *httpProtocolFacts) observeFastCookie(id ragel.FastFieldID, hasItem bool) {
	if !hasItem || (id.Part != plans.FlowCookieValue && !(id.Part == plans.FlowCookieName && id.Bare)) {
		return
	}
	if id.Bare {
		p.cookieFragments++
		return
	}
	if id.ItemFlags&ragel.FastItemDup != 0 {
		p.cookieDuplicates++
	}
	if id.ItemFlags&ragel.FastItemDupUnk != 0 {
		p.cookieNamesIncomplete = true
	}
	if id.ItemFlags&(ragel.FastItemBadName|ragel.FastItemUnbal) != 0 {
		p.cookieAnomalies++
	}
}

func (p *fieldProjection) CommitEmpty(id ragel.FastFieldID, role ragel.Role, rawStart, rawEnd int, view ragel.GrammarView, alias bool, status ragel.GrammarStatus, hasItem bool) {
	c := &p.coverage
	c.fields++
	c.status |= status
	c.unavailable++
	w := p.fast.ws
	st := &w.emitSt
	if (id.Part == plans.FlowCookieValue || id.Part == plans.FlowCookieName && id.Bare) && !hasItem {
		w.frame.batch.stats.Incomplete = true
		return
	}
	st.proto.observeFastCookie(id, hasItem)
	if id.Part == plans.FlowJSONName || id.Part == plans.FlowJSONString || id.Part == plans.FlowJSONLiteral || (id.Part == plans.FlowOpaque && st.proto.jsonSeen) {
		raw := clampRawSlice(w.emitReq, rawStart, rawEnd)
		if (w.emitLim.MaxRegions == 0 || len(w.frame.batch.slots) < w.emitLim.MaxRegions) &&
			(w.emitLim.MaxBytes == 0 || w.budget.used+len(raw) <= w.emitLim.MaxBytes) {
			st.proto.observeJSONField(id.Part, int(id.Parent), id.ScopeID, id.ScopeTag, unsafe.String(unsafe.SliceData(raw), len(raw)), &w.jsonKeys)
		}
	}
	if id.Part != plans.FlowBody && role == flowWire || role == 0 {
		return
	}
	if id.Part == plans.FlowHeaderValue {
		if isDroppedTransportHeaderRole(id.PropRole) {
			return
		}
	} else if id.Part == plans.FlowPartHeader || id.Part == plans.FlowPartData {
		st.proto.request.upload = true
		st.proto.request.bodyUpload = true
		if id.Part == plans.FlowPartData {
			st.proto.curPartFnScript = false
			st.proto.curPartFnSafe = false
			st.proto.curPartCTDisguise = false
			st.proto.curPartCTExec = false
		}
	}
	const hardGap = ragel.Pending | ragel.Partial | ragel.Overflow | ragel.Truncated
	if status&hardGap != 0 {
		w.frame.batch.stats.Incomplete = true
		return
	}
	w.emitFastZeroRisk(id, rawStart, rawEnd, 0, 0, status, ragel.SyntaxWindow{}, &zeroVec2x, false, nil, nil, -1, 0, ragel.DeferredSketch12{}, nil, false)
}

func (p *fieldProjection) CommitConstant(id ragel.FastFieldID, role ragel.Role, rawStart, rawEnd int, view ragel.GrammarView, alias bool, exact uint16, status ragel.GrammarStatus, hasItem bool) bool {
	if status != 0 {
		return false
	}
	if (id.Part == plans.FlowCookieValue || id.Part == plans.FlowCookieName && id.Bare) && !hasItem {
		return false
	}
	tok := exactProtocolToken(id.Part, exact)
	if tok == 0 {
		return false
	}
	e, ok := protocolEntry(tok)
	if !ok {
		return false
	}
	c := &p.coverage
	c.fields++
	c.views++
	c.projected++
	w := p.fast.ws
	st := &w.emitSt
	st.proto.observeFastCookie(id, hasItem)
	if id.Part == plans.FlowJSONName || id.Part == plans.FlowJSONString || id.Part == plans.FlowJSONLiteral || (id.Part == plans.FlowOpaque && st.proto.jsonSeen) {
		raw := clampRawSlice(w.emitReq, rawStart, rawEnd)
		if (w.emitLim.MaxRegions == 0 || len(w.frame.batch.slots) < w.emitLim.MaxRegions) &&
			(w.emitLim.MaxBytes == 0 || w.budget.used+len(raw) <= w.emitLim.MaxBytes) {
			st.proto.observeJSONField(id.Part, int(id.Parent), id.ScopeID, id.ScopeTag, unsafe.String(unsafe.SliceData(raw), len(raw)), &w.jsonKeys)
		}
	}
	v := &e.prefix
	if id.Part == plans.FlowHeaderValue {
		markHit := plans.HeaderAnomalyMarkHit(id.PropRole, id.ValMask, e.rawByteMask)
		if markHit {
			st.proto.request.anomaly = max(st.proto.request.anomaly, 0.55)
		}
		risk := maxParamSlotAttack(v)
		switch id.PropRole {
		case plans.HeaderUserAgent:
			st.proto.request.agent.present = true
			if v[DimReconScannerSignal] >= 0.35 || risk >= 0.45 {
				st.proto.request.agent.scannerTool = true
			}
		case plans.HeaderTrust, plans.HeaderRoute, plans.HeaderHost:
			if risk >= 0.35 || markHit {
				st.proto.trust |= HTTPTrustSyntaxInjection
				st.proto.request.anomaly = max(st.proto.request.anomaly, 0.85)
			}
		}
		if risk < 0.15 {
			return true
		}
		w.emitFastWithRisk(id, rawStart, rawEnd, 0, 0, 0, ragel.SyntaxWindow{}, v, risk)
		return true
	}
	risk := maxParamSlotAttack(v)
	w.emitFastWithRisk(id, rawStart, rawEnd, 0, 0, 0, ragel.SyntaxWindow{}, v, risk)
	return true
}

func (p *fieldProjection) CommitDropped(id ragel.FastFieldID, rawStart, rawEnd int, stats *ragel.CompactZeroStats) bool {
	if id.Part != plans.FlowHeaderValue || !isDroppedTransportHeaderRole(id.PropRole) {
		return false
	}
	pl := p.fast.plan
	if stats == nil || stats.BytesTotal <= 0 || stats.HighBytes >= 12 || stats.RawTrim.LastByte == '#' {
		return false
	}
	forms := pl.numbers.forms.ProjectFlags(stats.Flags, stats.DirtyFlagWords)
	if forms&morphologyTrailingDotJWT != 0 {
		return false
	}
	if !zeroWitnessAbsentCompact(stats, &pl.flags, &pl.classicalAndHexMask) {
		return false
	}
	c := &p.coverage
	c.fields++
	c.views++
	c.projected++
	if plans.HeaderAnomalyMarkHit(id.PropRole, id.ValMask, stats.RawByteMask) {
		st := &p.fast.ws.emitSt
		st.proto.request.anomaly = max(st.proto.request.anomaly, 0.55)
	}
	return true
}

func (p *fieldProjection) CommitScalar(id ragel.FastFieldID, role ragel.Role, rawStart, rawEnd int, view ragel.GrammarView, alias bool, hasItem bool, keyStart, keyEnd int, v *ragel.ViewFacts, sketch ragel.DeferredSketch12) bool {
	if id.Part == plans.FlowPartHeader || id.Part == plans.FlowPartData || id.ScopeID > 1 {
		return false
	}
	if (id.Part == plans.FlowCookieValue || id.Part == plans.FlowCookieName && id.Bare) && !hasItem {
		return false
	}
	if (id.Part != plans.FlowBody && role == flowWire) || role == 0 {
		return false
	}
	kind, boolean, ok := projector.ClassifyScalarView(v)
	if !ok {
		return false
	}
	w := p.fast.ws
	canDelay := w.context.builder == nil && w.context.route == nil && !w.context.telemetry.active
	vec := &p.fast.scalarVec
	clear(vec[:16])
	vec[DimHeadTailDiverge] = 0
	vec[Dim2xSuppressCleanStruct] = 0
	if p.fast.scalarSpecDirty {
		clear(vec[TransitionDimStart : SketchDimStart+SketchDimCount])
		p.fast.scalarSpecDirty = false
	}
	if !projector.WriteScalarClassified((*[128]float32)(vec), &v.Terminal.Rollup, kind, boolean, canDelay) {
		return false
	}
	if !canDelay && sketch.Matches(false) {
		sketch.Write((*[SketchDimCount]float32)(vec[SketchDimStart:SketchDimStart+SketchDimCount]), false)
	}
	if !canDelay || v.Bytes < 3 {
		p.fast.scalarSpecDirty = true
	}
	c := &p.coverage
	c.fields++
	c.views++
	c.projected++
	w.emitSt.proto.observeFastCookie(id, hasItem)
	if id.Part == plans.FlowJSONName || id.Part == plans.FlowJSONString || id.Part == plans.FlowJSONLiteral || (id.Part == plans.FlowOpaque && w.emitSt.proto.jsonSeen) {
		raw := clampRawSlice(w.emitReq, rawStart, rawEnd)
		if (w.emitLim.MaxRegions == 0 || len(w.frame.batch.slots) < w.emitLim.MaxRegions) &&
			(w.emitLim.MaxBytes == 0 || w.budget.used+len(raw) <= w.emitLim.MaxBytes) {
			w.emitSt.proto.observeJSONField(id.Part, int(id.Parent), id.ScopeID, id.ScopeTag, unsafe.String(unsafe.SliceData(raw), len(raw)), &w.jsonKeys)
		}
	}
	markHit := id.Part == plans.FlowHeaderValue && plans.HeaderAnomalyMarkHit(id.PropRole, id.ValMask, v.Mask)
	if !alias && (view == ragel.PercentView || view == ragel.FormView) && v.Mask[0]&1 != 0 && w.context.active {
		if id.Part == plans.FlowQueryValue || id.Part == plans.FlowTarget || id.Part == plans.FlowFormValue {
			loc := LocQuery
			if id.Part == plans.FlowTarget {
				loc = LocPath
			} else if id.Part == plans.FlowFormValue {
				loc = LocBody
			}
			w.context.signalIndex, w.context.signalLoc = len(w.frame.batch.slots), loc
			w.context.flags |= HTTPEncodedNUL
		}
	}
	w.emitFastScalar(id, rawStart, rawEnd, keyStart, keyEnd, v.Surface.Window, vec, canDelay, &v.Terminal.Rollup, sketch, kind == uint8(fielddecision.ScalarNumber), &p.fast.scalarSpecDirty, markHit)
	return true
}

func (p *fieldProjection) CommitZeroAction(id ragel.FastFieldID, role ragel.Role, rawStart, rawEnd int, view ragel.GrammarView, alias bool, hasItem bool, keyStart, keyEnd int, unclosed bool, imbalance int, win ragel.SyntaxWindow, stats *ragel.CompactZeroStats) bool {
	if id.Part == plans.FlowPartHeader || id.Part == plans.FlowPartData || id.ScopeID > 1 {
		return false
	}
	if (id.Part == plans.FlowCookieValue || id.Part == plans.FlowCookieName && id.Bare) && !hasItem {
		return false
	}
	if (id.Part != plans.FlowBody && role == flowWire) || role == 0 {
		return false
	}
	pl := p.fast.plan
	if stats == nil || !stats.HasEntropy || stats.BytesTotal <= 0 || stats.HighBytes >= 12 || stats.RawTrim.LastByte == '#' {
		return false
	}
	n := stats.BytesTotal
	rawBin := float64(stats.Ctrls) / float64(n)
	validUTF8 := stats.HighBytes == 0 || stats.ValidUTF8
	if !validUTF8 && stats.HighBytes > 0 {
		rawBin += float64(stats.HighBytes) / float64(n)
	}
	if clamp01(rawBin*2.5) >= 0.45 {
		return false
	}
	forms := pl.numbers.forms.ProjectFlags(stats.Flags, stats.DirtyFlagWords)
	if forms&morphologyTrailingDotJWT != 0 {
		return false
	}
	if !zeroWitnessAbsentCompact(stats, &pl.flags, &pl.classicalAndHexMask) {
		return false
	}
	c := &p.coverage
	c.fields++
	c.views++
	c.projected++
	if alias {
		c.shared++
	}
	w := p.fast.ws
	w.emitSt.proto.observeFastCookie(id, hasItem)
	if id.Part == plans.FlowJSONName || id.Part == plans.FlowJSONString || id.Part == plans.FlowJSONLiteral || (id.Part == plans.FlowOpaque && w.emitSt.proto.jsonSeen) {
		raw := clampRawSlice(w.emitReq, rawStart, rawEnd)
		if (w.emitLim.MaxRegions == 0 || len(w.frame.batch.slots) < w.emitLim.MaxRegions) &&
			(w.emitLim.MaxBytes == 0 || w.budget.used+len(raw) <= w.emitLim.MaxBytes) {
			w.emitSt.proto.observeJSONField(id.Part, int(id.Parent), id.ScopeID, id.ScopeTag, unsafe.String(unsafe.SliceData(raw), len(raw)), &w.jsonKeys)
		}
	}
	markHit := id.Part == plans.FlowHeaderValue && plans.HeaderAnomalyMarkHit(id.PropRole, id.ValMask, stats.RawByteMask)
	if id.Part == plans.FlowHeaderValue && id.PropRole == plans.HeaderReferer && w.context.active && w.context.screen {
		if fid := pl.flags.uriSchemeHTTP; stats.Flags[fid>>6]&(uint64(1)<<(fid&63)) != 0 {
			w.context.page = true
		}
	}
	if id.Part == plans.FlowHeaderValue && id.PropRole == plans.HeaderUserAgent {
		ag := &w.emitSt.proto.request.agent
		ag.present = true
		fl := &pl.flags
		switch {
		case stats.Flags[fl.uaScannerTool>>6]&(uint64(1)<<(fl.uaScannerTool&63)) != 0:
			ag.scannerTool = true
		case stats.Flags[fl.uaAICLIAgent>>6]&(uint64(1)<<(fl.uaAICLIAgent&63)) != 0:
			ag.aiOrCLIAgent = true
		case stats.Flags[fl.uaSDKClient>>6]&(uint64(1)<<(fl.uaSDKClient&63)) != 0:
			ag.sdkClient = true
		case stats.Flags[fl.uaMozilla5>>6]&(uint64(1)<<(fl.uaMozilla5&63)) != 0 &&
			stats.Flags[fl.uaBrowserEngine>>6]&(uint64(1)<<(fl.uaBrowserEngine&63)) != 0:
			ag.mozilla5 = true
			ag.browserEngine = true
		}
	}
	if id.Part == plans.FlowTarget {
		if slashes := stats.Slashes; slashes > 0 {
			w.emitSt.proto.request.depth = min(8, slashes)
		} else if n > 0 {
			w.emitSt.proto.request.depth = 1
		}
	}
	if id.Part == plans.FlowHeaderValue && isDroppedTransportHeaderRole(id.PropRole) {
		if markHit {
			w.emitSt.proto.request.anomaly = max(w.emitSt.proto.request.anomaly, 0.55)
		}
		return true
	}
	if !alias && (view == ragel.PercentView || view == ragel.FormView) && stats.RawByteMask[0]&1 != 0 && w.context.active {
		if id.Part == plans.FlowQueryValue || id.Part == plans.FlowTarget || id.Part == plans.FlowFormValue {
			loc := LocQuery
			if id.Part == plans.FlowTarget {
				loc = LocPath
			} else if id.Part == plans.FlowFormValue {
				loc = LocBody
			}
			w.context.signalIndex, w.context.signalLoc = len(w.frame.batch.slots), loc
			w.context.flags |= HTTPEncodedNUL
		}
	}
	canDelay := w.context.builder == nil && w.context.route == nil && !w.context.telemetry.active
	vec := &p.fast.zeroVec
	clear(vec[:24])
	vec[Dim2xSuppressProse] = 0
	vec[Dim2xSuppressSafeURI] = 0
	vec[Dim2xSuppressCleanStruct] = 0
	if p.fast.zeroSpecDirty {
		clear(vec[TransitionDimStart : SketchDimStart+SketchDimCount])
		p.fast.zeroSpecDirty = false
	}
	projectZeroActionCompact(stats, unclosed, imbalance, forms, &pl.flags, vec, canDelay)
	if stats.RawSketch12 != nil || (!canDelay && (n > 1 || stats.Sketch.Width() > 0)) {
		p.fast.zeroSpecDirty = true
	}
	w.emitFastZeroRisk(id, rawStart, rawEnd, keyStart, keyEnd, 0, win, vec, canDelay, nil, stats.Trans, stats.ZeroIdx, n, stats.Sketch, &p.fast.zeroSpecDirty, markHit)
	return true
}

func zeroWitnessAbsentCompact(st *ragel.CompactZeroStats, flags *payloadFlagIDs, classicalAndHexMask *[ragel.FlagWords]uint64) bool {
	n := st.BytesTotal
	m := &st.RawByteMask
	if n >= 4 && n <= 65536 && mayHaveGhostBits(*m) {
		terms, bound := st.LiteralMask(projectionDocumentTerms.LiteralMask)
		if m[3]&^uint64(0xf) != 0 || !bound || terms[0]&projectionEscapeLead != 0 {
			return false
		}
		return !classicalCompact(st, n, m, flags, terms[0], bound)
	}
	if n < 6 {
		return true
	}
	const (
		binCtrl0 = uint64(0xffffffff) &^ (1<<'\t' | 1<<'\n' | 1<<'\r')
		clsMask1 = (uint64(1) << ('c' - 64)) | (uint64(1) << ('l' - 64)) | (uint64(1) << ('s' - 64))
		gmMask1  = (uint64(1) << ('G' - 64)) | (uint64(1) << ('M' - 64))
		rOAt1    = (uint64(1) << ('@' - 64)) | (uint64(1) << ('O' - 64)) | (uint64(1) << ('r' - 64))
		colon0   = (uint64(1) << ':') | (uint64(1) << '0')
	)
	if !st.Intersects(classicalAndHexMask) &&
		m[0]&binCtrl0 == 0 && m[1]>>63 == 0 && m[2]|m[3] == 0 &&
		m[0]&(uint64(1)<<'<') == 0 &&
		m[1]&((uint64(1)<<('['-64))|(uint64(1)<<('\\'-64))) == 0 &&
		!(m[0]&(uint64(1)<<'\n') != 0 && st.RawTrim.LeadWS == 0 && (st.RawTrim.FirstByte == 'c' || st.RawTrim.FirstByte == '(' || st.RawTrim.FirstByte == 'i')) &&
		!(m[0]&(uint64(1)<<'.') != 0 && (mayHaveRuntimeFactory(*m, n) || (n <= 1024 && m[1]&clsMask1 == clsMask1))) &&
		!(m[0]&colon0 == colon0 && m[1]&rOAt1 == rOAt1) &&
		!(n >= 28 && (st.RawTrim.TrailWS == 0 && st.RawTrim.LastByte == 'B' && m[1]&gmMask1 == gmMask1 ||
			m[1]&(uint64(1)<<('_'-64)) != 0 && (m[1]|((m[1]&(uint64(0x3ffffff)<<1))<<32))&haltCompilerLettersMask == haltCompilerLettersMask)) {
		return true
	}
	terms, bound := st.LiteralMask(projectionDocumentTerms.LiteralMask)
	return !classicalCompact(st, n, m, flags, terms[0], bound)
}

func classicalCompact(st *ragel.CompactZeroStats, n int, m *[4]uint64, flags *payloadFlagIDs, docBits uint64, bound bool) bool {
	if n < 6 {
		return false
	}
	possible := func(g uint64) bool { return !bound || docBits&g != 0 }
	trim := &st.RawTrim
	if trim.LeadWS == 0 {
		fb := trim.FirstByte
		const binCtrl0 = uint64(0xffffffff) &^ (1<<'\t' | 1<<'\n' | 1<<'\r')
		if isBinaryNonASCIIHead(trim) && (m[0]&binCtrl0 != 0 || m[1]>>63 != 0 || m[2]|m[3] != 0) {
			return true
		}
		if (fb == 'c' || fb == 'H' || fb == 'M') && (m[0]&binCtrl0 != 0 || m[1]>>63 != 0) {
			return true
		}
		if (fb == 'c' || fb == '(' || fb == 'i') && maskHas(m, '\n') {
			return true
		}
	}
	if maskHas(m, 0x8c) && maskHas(m, 0x93) {
		return true
	}
	if n >= 28 {
		if trim.TrailWS == 0 && trim.LastByte == 'B' && maskHas(m, 'G') && maskHas(m, 'M') && possible(projectionFooter) {
			return true
		}
		folded := m[1] | ((m[1] & (uint64(0x3ffffff) << 1)) << 32)
		if maskHas(m, '_') && (n > 32768 || maskHas(m, ':') && maskHas(m, '"') && m[0]&(0x3ff<<'0') != 0) && folded&haltCompilerLettersMask == haltCompilerLettersMask && possible(projectionFooter) {
			return true
		}
	}
	var absent classicalPlan
	if !st.Flag(flags.classicalEncoded) {
		absent |= checkEncoded
	}
	if !st.Flag(flags.classicalAuthority) {
		absent |= checkAuthority
	}
	if !st.Flag(flags.classicalExpr) {
		absent |= checkExpression
	}
	if !st.Flag(flags.classicalObject) {
		absent |= checkStructure
	}
	if !st.Flag(flags.classicalMarkup) {
		absent |= checkMarkupAuth
	}
	hex := streamMarkerPossible(*m) && st.Flag(flags.hexMagicLead)
	plan, _ := classicalFacts(*m, n, true, absent, hex)
	if plan&checkAuthority != 0 && (!possible(projectionScheme) || (!st.Flag(flags.authRiskLead) && !possible(projectionAuthHost))) {
		plan &^= checkAuthority
	}
	if plan&checkExpression != 0 {
		hasRawOpen := possible(projectionExprOpenRaw)
		hasExprChange := maskHas(m, '\\') || possible(projectionExprChange)
		if hasRawOpen {
			if !hasExprChange {
				plan &^= checkExpression
			}
		} else if !possible(projectionExprOpenEnc) || (!maskHas(m, '%') && !hasExprChange) {
			plan &^= checkExpression
		}
	}
	if plan&checkBase64Encoded != 0 && (!st.Flag(flags.encodedLead) || !maskHas(m, '%') && !st.Flag(flags.encodedEdge)) {
		plan &^= checkBase64Encoded
	}
	if plan&checkPercentEncoded != 0 {
		// On CompactZeroStats, TrackRaw always has urlEncBytes == 0!
		plan &^= checkPercentEncoded
	}
	if plan&checkStructure != 0 && !hex && !possible(projectionStructLead) &&
		!(possible(projectionPHPLead) && maskHas(m, '"')) &&
		!(possible(projectionEscBreak) && maskHas(m, '.')) &&
		!(possible(projectionEscQuote) && vecplan.QuoteEscapeRelevant(*m)) &&
		!st.Flag(flags.tupleLead) && !st.Flag(flags.xmlFQCN) {
		xmlClass := maskHas(m, '<') && maskHas(m, '=') && possible(projectionXMLClass)
		if !xmlClass {
			plan &^= checkStructure
		}
	}
	if plan&^checkMarkupAuth != 0 {
		return true
	}
	if plan&checkMarkupAuth != 0 {
		if st.Flag(flags.jwtHeadLead) && maskHas(m, '.') {
			return true
		}
		if possible(projectionLDAPBind) && maskHas(m, '=') {
			return true
		}
		if n <= 1024 && maskHas(m, '.') && maskHas(m, 'c') && maskHas(m, 'l') && maskHas(m, 's') {
			if bits, known := st.LiteralBits(); !known || bits&(1<<factClassLoader) != 0 {
				return true
			}
		}
		if maskHas(m, '<') {
			tags, known := st.LiteralMask(markupTerms.LiteralMask)
			if !known {
				return true
			}
			a := tags[0]
			both := func(x, y int) bool { return a&(1<<x) != 0 && a&(1<<y) != 0 }
			if both(markupXinclude, markupHref) && a&(1<<markupRefScheme) != 0 ||
				both(markupEsi, markupSrc) ||
				a&(1<<markupXslStyle|1<<markupXslTransform) != 0 && a&(1<<markupXslDocument|1<<markupXslExtension) != 0 ||
				both(markupSsiExec, markupSsiCommand) ||
				both(markupSsiInclude, markupSsiLocation) && a&(1<<markupSsiResource) != 0 ||
				a&(1<<markupDoctype|1<<markupEntity) != 0 {
				return true
			}
		}
	}
	return mayHaveRuntimeFactory(*m, n) && possible(projectionRuntime)
}

func projectZeroActionCompact(st *ragel.CompactZeroStats, unclosed bool, imbalance int, forms uint64, flags *payloadFlagIDs, v2 *PVec2x, delaySpectrum bool) {
	n := st.BytesTotal
	m0, m1 := st.RawByteMask[0], st.RawByteMask[1]
	rawText := forms & textShapeMask
	points := 0
	if m0&(uint64(1)<<'.') != 0 {
		points = int(st.FreqDot)
	}
	sh := projector.Shape{
		Forms:    forms,
		Trimmed:  st.RawTrim.TrimLen,
		Spaces:   st.Spaces,
		Points:   points,
		Prefixed: st.RawTrim.FirstByte|0x20 == 'b',
		Padded:   st.RawTrim.LastByte == '=',
	}
	digits, alphas, uppers, lowers, b64Chars := st.Digits, st.Alphas, st.Uppers, st.Lowers, st.B64Chars
	symbols, distinctSyms := st.Symbols, st.DistinctSyms
	fn := float64(n)
	v2[DimNumericPurity] = sh.NumericPurity(n, digits, symbols, alphas)
	v2[DimAlphaIdentPurity] = sh.AlphaIdentPurity(n, alphas, digits, symbols, st.Spaces)
	v2[DimHashLike] = sh.HashUUIDLike(digits, alphas)
	b64 := sh.B64JWTLike(n, b64Chars, uppers, lowers, digits, st.CaseFlips, 0)
	v2[DimB64JWTLike] = b64
	if b64 >= 0.85 && v2[DimAlphaIdentPurity] > 0.28 {
		v2[DimAlphaIdentPurity] = 0.28
	}
	if n < len(scalarLenLog) {
		v2[DimPayloadLenLog] = scalarLenLog[n]
	} else {
		v2[DimPayloadLenLog] = clampScalar01(math.Log1p(fn) / math.Log1p(4096.0))
	}
	v2[DimShannonEntropy] = clampScalar01(st.Entropy / 8.0)
	if st.HasWinEntropy && st.MaxWinEntropy > st.MinWinEntropy {
		v2[DimEntropyJump] = clampScalar01((st.MaxWinEntropy - st.MinWinEntropy) / 5.0)
	}
	if symbols > 0 {
		denomSym := n
		if denomSym > 20 {
			denomSym = 20
		}
		v2[DimSymbolRichness] = clampScalar01(float64(distinctSyms) / float64(denomSym))
		v2[DimSymbolDensity] = clampScalar01(float64(symbols) / fn)
	}
	if st.AlphaAdj > 0 {
		v2[DimCaseFlipRate] = clampScalar01(float64(st.CaseFlips) / float64(st.AlphaAdj) * 1.6)
	}
	if n > 2 {
		runScore := max(float64(st.RepeatAdj)/float64(n-1), 0.75*float64(st.PeriodicAdj)/float64(n-1))
		v2[DimRepeatRunRatio] = clampScalar01(runScore)
		v2[DimTokenSwitchRate] = clampScalar01(float64(st.TokenSwitches) / float64(n-1) * 1.4)
	}
	half := n / 2
	if half >= 4 {
		var l1 float64
		tailN := float64(n - half)
		headN := float64(half)
		hr, tr := st.HeadRoles, st.TailRoles
		even := headN == tailN
		for r := 0; r < 6; r++ {
			a, b := hr[r], tr[r]
			if a == 0 && b == 0 || (even && a == b) {
				continue
			}
			l1 += math.Abs(float64(a)/headN - float64(b)/tailN)
		}
		v2[DimHeadTailDiverge] = clampScalar01(l1 * 0.5)
	}
	if st.RawTrim.TrimLen >= 2 {
		switch {
		case rawText&morphologyStructJSONRich != 0:
			v2[DimStructuredLike] = 0.95
		case rawText&morphologyStructJSONBare != 0:
			v2[DimStructuredLike] = 0.65
		case st.RawTrim.FirstByte == '<' && st.RawTrim.LastByte == '>' && st.Flag(flags.xmlCloseTag):
			if !st.Flag(flags.htmlDocMarkup) {
				v2[DimStructuredLike] = 0.85
			}
		case rawText&morphologyFormKV != 0:
			v2[DimStructuredLike] = 0.92
		case st.RawTrim.TrimLen >= 4 && st.RawTrim.TrimLen <= 96 && rawText&morphologySingleCleanKV != 0:
			v2[DimStructuredLike] = 0.88
		}
		hasAngle := m0&((uint64(1)<<'<')|(uint64(1)<<'>')) != 0
		hasNL := m0&((uint64(1)<<'\n')|(uint64(1)<<'\r')) != 0
		switch {
		case rawText&morphologySchemeStd6 != 0 && st.Spaces == 0:
			v2[DimURIPathLike] = 0.96
		case rawText&morphologyPathLead != 0 && st.Spaces == 0 && !hasAngle:
			v2[DimURIPathLike] = 0.88
		case st.Slashes >= 2 && st.Spaces == 0 && !hasAngle && !hasNL && m1&((uint64(1)<<('{'-64))|(uint64(1)<<('}'-64))) == 0 && st.HighBytes < 18:
			v2[DimURIPathLike] = 0.72
		case st.Backslashes >= 2 && st.Spaces == 0 && !hasNL && st.HighBytes < 18:
			v2[DimURIPathLike] = 0.68
		}
	}
	validUTF8 := st.HighBytes == 0 || st.ValidUTF8
	v2[DimNaturalTextLike] = computeNaturalTextLike(n, validUTF8, st.HighBytes, alphas, st.Vowels, st.Spaces, symbols)
	if st.Ctrls > 0 || (!validUTF8 && st.HighBytes > 0) {
		rawBin := float64(st.Ctrls) / fn
		if !validUTF8 && st.HighBytes > 0 {
			rawBin += float64(st.HighBytes) / fn
		}
		v2[DimBinaryCtrlRatio] = clamp01(rawBin * 2.5)
	}
	totalQuotes := st.QuotesSingle + st.QuotesDouble + st.QuotesTick
	if totalQuotes > 0 || unclosed {
		quoteScore := float64(totalQuotes) / math.Max(fn, 8.0) * 2.4
		if unclosed {
			if !(st.QuotesSingle == 1 && st.QuotesDouble == 0 && st.QuotesTick == 0 && st.Spaces >= 2 && forms&morphologyApostropheProse != 0) {
				quoteScore += 0.58
			}
		} else if quoteScore > 0.42 {
			quoteScore = 0.42
		}
		v2[DimQuoteImbalance] = clamp01(quoteScore)
	}
	if st.RawMaxNest > 0 || imbalance > 0 {
		v2[DimBracketNesting] = clamp01(float64(minInt(st.RawMaxNest, 4))*0.14 + float64(imbalance)*0.28)
	}
	if st.Spaces > 0 && st.WeirdSpaces > 0 {
		v2[DimWeirdWhitespace] = clamp01(float64(st.WeirdSpaces) / float64(st.Spaces))
	}
	if st.Backslashes > 0 {
		v2[DimEscapeDensity] = clamp01(float64(st.Backslashes) / math.Max(fn, 6.0) * 4.0)
	}
	if validUTF8 && v2[DimQuoteImbalance] < 0.48 && v2[DimNaturalTextLike] >= 0.68 && v2[DimSymbolDensity] < 0.14 {
		v2[Dim2xSuppressProse] = 0.94
	}
	if v2[DimQuoteImbalance] < 0.45 && st.QuotesSingle == 0 && st.QuotesTick == 0 &&
		m0&((uint64(1)<<'<')|(uint64(1)<<'>')) == 0 && m1&(uint64(1)<<('|'-64)) == 0 {
		noSpaces := m0&(uint64(1)<<' ') == 0 || st.RawTrim.TrimSpaces == 0
		normIsHTTP := noSpaces && rawText&morphologySchemeHTTP != 0
		normIsCleanPath := st.RawTrim.TrimLen >= 4 && rawText&morphologyCleanPath != 0 && st.Slashes >= 2 && noSpaces
		if (v2[DimURIPathLike] >= 0.85 || normIsHTTP || normIsCleanPath) && rawText&morphologyDoubleSlash == 0 {
			v2[Dim2xSuppressSafeURI] = 0.92
		} else if (m1&(uint64(1)<<('@'-64)) != 0 || m0&(uint64(1)<<':') != 0 || (m0&(uint64(1)<<'-') != 0 && st.FreqDash >= 2) || st.Slashes >= 2) &&
			((st.RawTrim.TrimLen >= 6 && st.RawTrim.TrimLen <= 96 && rawText&morphologyCleanEmail != 0) ||
				(st.RawTrim.TrimLen >= 19 && st.RawTrim.TrimLen <= 35 && rawText&morphologyCleanTimestamp != 0)) {
			v2[Dim2xSuppressSafeURI] = 0.95
		}
	}
	if b64 >= 0.85 && st.RawTrim.LastByte != '.' {
		v2[Dim2xSuppressCleanStruct] = 0.95
	} else if v2[DimStructuredLike] >= 0.85 && v2[DimQuoteImbalance] < 0.50 {
		v2[Dim2xSuppressCleanStruct] = 0.90
	}
	if !delaySpectrum && n > 1 {
		projectSyntaxSpectrum16(st.Trans, n-1, v2[TransitionDimStart:SketchDimStart])
	}
	if st.RawSketch12 != nil {
		copy(v2[SketchDimStart:SketchDimStart+SketchDimCount], st.RawSketch12[:])
	} else if !delaySpectrum && st.Sketch.Width() > 0 {
		st.Sketch.Write((*[SketchDimCount]float32)(v2[SketchDimStart:SketchDimStart+SketchDimCount]), false)
	}
}

func projectSyntaxSpectrum16(trans *[36]uint16, totalByteTrans int, dst []float32) {
	if totalByteTrans <= 255 {
		var packed uint64
		sum := 0
		for i := range trans {
			c := int(trans[i])
			packed += hadamard36Packed[i] * uint64(c)
			sum += c
		}
		if uint(sum) <= 255 {
			writePackedSpectrum(packed, sum, totalByteTrans, dst)
			return
		}
	}
	if totalByteTrans <= 65535 {
		var lo, hi uint64
		sumAll := 0
		for i := range trans {
			c := uint64(trans[i])
			lo += hadamard36PackedLo[i] * c
			hi += hadamard36PackedHi[i] * c
			sumAll += int(c)
		}
		if uint(sumAll) <= 65535 {
			scale := 1.5 / float64(max(totalByteTrans, 1))
			for k := 0; k < 4; k++ {
				sp := int((lo >> uint(k*16)) & 0xffff)
				v := float64(2*sp-sumAll) * scale
				dst[k] = float32(min(1.0, max(-1.0, v)))
			}
			for k := 0; k < 4; k++ {
				sp := int((hi >> uint(k*16)) & 0xffff)
				v := float64(2*sp-sumAll) * scale
				dst[k+4] = float32(min(1.0, max(-1.0, v)))
			}
			return
		}
	}
	var sumPos [TransitionDimCount]int
	sumAll := 0
	for t := 0; t < 36; t++ {
		c := int(trans[t])
		if c == 0 {
			continue
		}
		sumAll += c
		m := hadamard36ColMask[t]
		if m&0x01 != 0 {
			sumPos[0] += c
		}
		if m&0x02 != 0 {
			sumPos[1] += c
		}
		if m&0x04 != 0 {
			sumPos[2] += c
		}
		if m&0x08 != 0 {
			sumPos[3] += c
		}
		if m&0x10 != 0 {
			sumPos[4] += c
		}
		if m&0x20 != 0 {
			sumPos[5] += c
		}
		if m&0x40 != 0 {
			sumPos[6] += c
		}
		if m&0x80 != 0 {
			sumPos[7] += c
		}
	}
	scale := 1.5 / float64(max(totalByteTrans, 1))
	for k := 0; k < TransitionDimCount; k++ {
		v := float64(2*sumPos[k]-sumAll) * scale
		dst[k] = float32(min(1.0, max(-1.0, v)))
	}
}

type fastDelayedSlot struct {
	channels  uint64
	scSketch  [SketchDimCount]int16
	zeroIdx   int32
	valSlot   int32
	sketchOff uint32
	sketchLen uint16
	width     uint16
	active    bool
	scalar    bool
}

func (w *HTTPRegionWorkspace) finishFastSlot(sl *fastDelayedSlot, dst *[88]float32) {
	n := int(sl.width)
	if sl.scalar {
		if n > 1 {
			projector.WriteSpectrum(sl.channels, n-1, n-1, dst[TransitionDimStart:SketchDimStart])
		}
		if sl.sketchLen > 0 {
			dsk := w.session.resolveDeferredSketch(sl.sketchOff, sl.sketchLen, sl.width)
			dsk.Write((*[SketchDimCount]float32)(dst[SketchDimStart:SketchDimStart+SketchDimCount]), false)
		} else if n >= 3 {
			projector.FinishSketch((*[SketchDimCount]float32)(dst[SketchDimStart:SketchDimStart+SketchDimCount]), sl.scSketch, n)
		}
	} else {
		if sl.zeroIdx >= 0 && n > 1 {
			if tr := w.session.resolveZeroTrans(sl.zeroIdx); tr != nil {
				projectSyntaxSpectrum16(tr, n-1, dst[TransitionDimStart:SketchDimStart])
			}
		}
		if sl.sketchLen > 0 {
			dsk := w.session.resolveDeferredSketch(sl.sketchOff, sl.sketchLen, sl.width)
			dsk.Write((*[SketchDimCount]float32)(dst[SketchDimStart:SketchDimStart+SketchDimCount]), false)
		}
	}
	if sl.valSlot >= 0 && int(sl.valSlot) < len(w.values.slots) {
		copy(w.values.slots[sl.valSlot].vector[TransitionDimStart:SketchDimStart+SketchDimCount],
			dst[TransitionDimStart:SketchDimStart+SketchDimCount])
	}
	sl.active = false
}

func setFastDelayedSlot(dst *[]fastDelayedSlot, slot int, val fastDelayedSlot) {
	for len(*dst) <= slot {
		*dst = append(*dst, fastDelayedSlot{})
	}
	(*dst)[slot] = val
}

func finishFastDelayed(v *PVec2x, rollup *ragel.Rollup, trans *[36]uint16, transN int, sketch ragel.DeferredSketch12) {
	if rollup != nil {
		if sketch.Matches(false) {
			projector.FinishScalarSpectrumOnly((*[128]float32)(v), rollup)
			sketch.Write((*[SketchDimCount]float32)(v[SketchDimStart:SketchDimStart+SketchDimCount]), false)
		} else {
			projector.FinishScalarDelayed((*[128]float32)(v), rollup)
		}
	} else {
		if trans != nil && transN > 1 {
			projectSyntaxSpectrum16(trans, transN-1, v[TransitionDimStart:SketchDimStart])
		}
		if sketch.Width() > 0 {
			sketch.Write((*[SketchDimCount]float32)(v[SketchDimStart:SketchDimStart+SketchDimCount]), false)
		}
	}
}

func (w *HTTPRegionWorkspace) emitFastScalar(
	id ragel.FastFieldID,
	rawStart, rawEnd, keyStart, keyEnd int,
	win ragel.SyntaxWindow,
	v *PVec2x,
	delayed bool,
	rollup *ragel.Rollup,
	sketch ragel.DeferredSketch12,
	isNumber bool,
	specDirty *bool,
	markHit bool,
) {
	rawReq := w.emitReq
	raw := clampRawSlice(rawReq, rawStart, rawEnd)
	text := unsafe.String(unsafe.SliceData(raw), len(raw))
	st := &w.emitSt

	var (
		loc       ParamLocation
		locIdx    int
		name      string
		container uint8
		isIdent   bool
	)
	switch id.Part {
	case plans.FlowTarget:
		if st.proto.request.depth == 0 && len(raw) > 0 {
			st.proto.request.depth = 1
		}
		st.rawTarget = text
		loc, locIdx, name = LocPath, 0, "_uri_path"
	case plans.FlowHeaderValue:
		if markHit {
			st.proto.request.anomaly = max(st.proto.request.anomaly, 0.55)
		}
		switch id.PropRole {
		case plans.HeaderUserAgent:
			st.proto.request.agent.present = true
		case plans.HeaderTrust, plans.HeaderRoute, plans.HeaderHost:
			if markHit {
				st.proto.trust |= HTTPTrustSyntaxInjection
				st.proto.request.anomaly = max(st.proto.request.anomaly, 0.85)
			}
		}
		if isDroppedTransportHeaderRole(id.PropRole) {
			return
		}
		loc, locIdx = LocHeader, 3
		if int(id.Parent) == st.pendingHeaderPar {
			name = st.pendingHeader
		}
	case plans.FlowQueryName:
		st.pendingKey, st.pendingKeyPar = text, int(id.Parent)
		loc, locIdx, name = LocQuery, 1, text
		isIdent = !id.Bare
	case plans.FlowQueryValue:
		loc, locIdx = LocQuery, 1
		if int(id.Parent) == st.pendingKeyPar {
			name = st.pendingKey
		}
	case plans.FlowCookieName:
		st.pendingKey, st.pendingKeyPar = text, int(id.Parent)
		loc, locIdx, name = LocCookie, 4, text
		isIdent = !id.Bare
	case plans.FlowCookieValue:
		loc, locIdx = LocCookie, 4
		if int(id.Parent) == st.pendingKeyPar {
			name = st.pendingKey
		}
	case plans.FlowFormName:
		st.pendingKey, st.pendingKeyPar = text, int(id.Parent)
		loc, locIdx, name, container = LocBody, 2, text, httpForm
		isIdent = !id.Bare
	case plans.FlowFormValue:
		loc, locIdx, container = LocBody, 2, httpForm
		if int(id.Parent) == st.pendingKeyPar {
			name = st.pendingKey
		}
	case plans.FlowJSONName:
		loc, locIdx, name, container = LocBody, 2, text, httpJSON
		isIdent = !id.Bare
	case plans.FlowJSONString, plans.FlowJSONLiteral:
		loc, locIdx, container = LocBody, 2, httpJSON
		if keyEnd > 0 && keyStart >= 0 && keyStart <= keyEnd && keyEnd <= rawStart {
			name = unsafe.String(unsafe.SliceData(rawReq[keyStart:keyEnd]), keyEnd-keyStart)
		}
	case plans.FlowPartHeader, plans.FlowPartData:
		st.proto.request.upload = true
		st.proto.request.bodyUpload = true
		loc, locIdx, name, container = LocBody, 2, st.pendingPart, httpMultipart
	case plans.FlowBody, plans.FlowOpaque:
		loc, locIdx, name = LocBody, 2, "_body"
	default:
		return
	}

	b := &w.frame.batch
	if w.emitLim.MaxRegions > 0 && len(b.slots) >= w.emitLim.MaxRegions {
		b.stats.mark(HTTPFieldLimit)
		return
	}
	if w.emitLim.MaxBytes > 0 && w.budget.used+len(raw) > w.emitLim.MaxBytes {
		b.stats.mark(HTTPPayloadLimit)
		return
	}

	idx := len(b.slots)
	b.slots = append(b.slots, httpParamRef{loc: loc, name: name, value: text})
	if w.work != nil {
		b.rawSlices = append(b.rawSlices, raw)
	}
	m := w.views.appendFast(len(raw), container, isIdent, false, 0)
	if container == httpJSON {
		m.scope = int(id.ScopeID)
		if id.ScopeID != 0 {
			m.depth = 1
		}
	}
	if w.views.short != nil {
		if idx < httpShortGroupLimit {
			w.short.refs = b.slots
		} else {
			w.spillShortGroups(b.slots)
		}
	} else if w.views.useLarge {
		w.views.large.refs = b.slots
	}
	w.budget.used += len(raw)

	if isIdent {
		st.hasIdentifiers = true
		w.totals.identifiers++
		w.totals.identifierBytes += len(raw)
		if isNumber {
			m.shape, m.fit = DimNumericPurity+1, 1
		} else {
			var shape uint8
			var fit float32
			if x := v[DimNumericPurity]; x > fit {
				fit, shape = x, DimNumericPurity+1
			}
			if x := v[DimAlphaIdentPurity]; x > fit {
				fit, shape = x, DimAlphaIdentPurity+1
			}
			if x := v[DimHashLike]; x > fit {
				fit, shape = x, DimHashLike+1
			}
			if x := v[DimB64JWTLike]; x > fit {
				fit, shape = x, DimB64JWTLike+1
			}
			if x := v[DimNaturalTextLike]; x > fit {
				fit, shape = x, DimNaturalTextLike+1
			}
			m.shape, m.fit = shape, fit
		}
		m.risk = 0
		const score float32 = .01
		w.peak[locIdx] = max(w.peak[locIdx], score)
		if w.canSparseSkip() {
			w.zeroSignalSkipped++
			w.zeroSignalBytes += len(raw)
			return
		}
		if slot, ok := w.identifiers.top.Offer(idx, score); ok {
			if slot == len(w.identifiers.fields) {
				w.identifiers.fields = append(w.identifiers.fields, identifierSlot{})
			}
			if delayed {
				skOff, skLen, _ := sketch.KeyRef()
				if sketch.Matches(false) && skLen == 0 {
					finishFastDelayed(v, rollup, nil, 0, sketch)
					*specDirty = true
					if slot < len(w.fastIdentLate) {
						w.fastIdentLate[slot].active = false
					}
				} else {
					setFastDelayedSlot(&w.fastIdentLate, slot, fastDelayedSlot{
						channels:  rollup.Channels,
						scSketch:  rollup.Sketch,
						zeroIdx:   -1,
						valSlot:   -1,
						sketchOff: skOff,
						sketchLen: skLen,
						width:     uint16(rollup.Width),
						active:    true,
						scalar:    true,
					})
				}
			} else if slot < len(w.fastIdentLate) {
				w.fastIdentLate[slot].active = false
			}
			copy(w.identifiers.fields[slot].prefix[:], v[:88])
			w.identifiers.fields[slot].window = win
		}
		return
	}

	w.totals.observeScalarAt(&w.views, idx, locIdx, loc, name, v, isNumber)
	var score float32
	if r := w.ranker; r != nil && len(r.trees) > 0 {
		if isNumber && len(raw) <= maxPendingDecimal && r.zeroSignalFast {
			score = r.decimalScores[len(raw)]
		} else if delayed {
			if prob, ok := r.tryBandRankFiltered(v[:88], true, r.scalarBands); ok {
				score = prob * prob
			} else {
				if !r.canDeferSpectrum(v[:88]) {
					finishFastDelayed(v, rollup, nil, 0, sketch)
					*specDirty = true
					delayed = false
				}
				p := r.fullProbability(v[:88])
				score = p * p
			}
		} else if prob, ok := r.tryBandRankFiltered(v[:88], false, r.scalarBands); ok {
			score = prob * prob
		} else {
			p := r.fullProbability(v[:88])
			score = p * p
		}
	}

	w.peak[locIdx] = max(w.peak[locIdx], score)
	if w.canSparseSkip() && score < minHTTPValueRank && isCleanSparseZeroVector(v, id.Part, id.PropRole, false, markHit) {
		w.recordSparseZeroValue(loc, len(raw), m.shape, m.fit, v, win)
		return
	}
	if w.collectGlobal {
		if locIdx == 4 {
			w.activeCookieValues++
		}
		w.aggregate.shape.observeScalarAt(v, win, w.values.globalPeaks)
	}
	if w.context.active {
		if w.context.builder != nil || w.context.route != nil || w.context.telemetry.active {
			if w.context.builder != nil || w.context.route != nil {
				w.views.coldDirty = true
			}
			w.context.fieldAt(idx, b.slots[idx], m, v, score, nil)
		} else if w.context.screen && score >= minHTTPValueRank {
			w.context.conflict = true
		}
	}
	slot, kept := w.top.Offer(idx, score)
	if kept {
		w.keptValues++
		if score < w.worstValueScore {
			w.worstValueScore = score
		}
		if slot == len(w.prefixes) {
			w.prefixes = append(w.prefixes, [88]float32{})
		}
		valSlot := -1
		if w.values.active {
			valSlot = w.values.reserve(slot, 0)
		}
		if delayed {
			skOff, skLen, _ := sketch.KeyRef()
			if sketch.Matches(false) && skLen == 0 {
				finishFastDelayed(v, rollup, nil, 0, sketch)
				*specDirty = true
				if slot < len(w.fastTopLate) {
					w.fastTopLate[slot].active = false
				}
			} else {
				setFastDelayedSlot(&w.fastTopLate, slot, fastDelayedSlot{
					channels:  rollup.Channels,
					scSketch:  rollup.Sketch,
					zeroIdx:   -1,
					valSlot:   int32(valSlot),
					sketchOff: skOff,
					sketchLen: skLen,
					width:     uint16(rollup.Width),
					active:    true,
					scalar:    true,
				})
			}
		} else if slot < len(w.fastTopLate) {
			w.fastTopLate[slot].active = false
		}
		copy(w.prefixes[slot][:], v[:88])
		if w.collectWindows {
			if slot == len(w.windows) {
				w.windows = append(w.windows, win)
			} else {
				w.windows[slot] = win
			}
		}
		if valSlot >= 0 {
			dst := &w.values.slots[valSlot]
			*dst = httpValueSlot{}
			valueOrigin{
				location: uint8(locIdx),
				form:     container == httpForm,
				json:     container == httpJSON,
				nonempty: len(raw) > 0,
				kind:     valueScalar,
			}.project(&dst.vector, (*[DimValuePath]float32)(v[:DimValuePath]), nil, nil)
		}
	}
}

func (w *HTTPRegionWorkspace) emitFastZeroRisk(
	id ragel.FastFieldID,
	rawStart, rawEnd, keyStart, keyEnd int,
	status ragel.GrammarStatus,
	win ragel.SyntaxWindow,
	v *PVec2x,
	delayed bool,
	rollup *ragel.Rollup,
	trans *[36]uint16,
	zeroIdx int32,
	transN int,
	sketch ragel.DeferredSketch12,
	specDirty *bool,
	markHit bool,
) {
	rawReq := w.emitReq
	raw := clampRawSlice(rawReq, rawStart, rawEnd)
	text := unsafe.String(unsafe.SliceData(raw), len(raw))
	st := &w.emitSt

	var (
		loc       ParamLocation
		locIdx    int
		name      string
		container uint8
		isIdent   bool
	)
	switch id.Part {
	case plans.FlowTarget:
		if st.proto.request.depth == 0 && len(raw) > 0 {
			st.proto.request.depth = 1
		}
		st.rawTarget = text
		loc, locIdx, name = LocPath, 0, "_uri_path"
	case plans.FlowHeaderValue:
		if markHit {
			st.proto.request.anomaly = max(st.proto.request.anomaly, 0.55)
		}
		switch id.PropRole {
		case plans.HeaderUserAgent:
			st.proto.request.agent.present = true
		case plans.HeaderTrust, plans.HeaderRoute, plans.HeaderHost:
			if markHit {
				st.proto.trust |= HTTPTrustSyntaxInjection
				st.proto.request.anomaly = max(st.proto.request.anomaly, 0.85)
			}
		}
		if isDroppedTransportHeaderRole(id.PropRole) {
			return
		}
		loc, locIdx = LocHeader, 3
		if int(id.Parent) == st.pendingHeaderPar {
			name = st.pendingHeader
		}
	case plans.FlowQueryName:
		st.pendingKey, st.pendingKeyPar = text, int(id.Parent)
		loc, locIdx, name = LocQuery, 1, text
		isIdent = !id.Bare
	case plans.FlowQueryValue:
		loc, locIdx = LocQuery, 1
		if int(id.Parent) == st.pendingKeyPar {
			name = st.pendingKey
		}
	case plans.FlowCookieName:
		st.pendingKey, st.pendingKeyPar = text, int(id.Parent)
		loc, locIdx, name = LocCookie, 4, text
		isIdent = !id.Bare
	case plans.FlowCookieValue:
		loc, locIdx = LocCookie, 4
		if int(id.Parent) == st.pendingKeyPar {
			name = st.pendingKey
		}
	case plans.FlowFormName:
		st.pendingKey, st.pendingKeyPar = text, int(id.Parent)
		loc, locIdx, name, container = LocBody, 2, text, httpForm
		isIdent = !id.Bare
	case plans.FlowFormValue:
		loc, locIdx, container = LocBody, 2, httpForm
		if int(id.Parent) == st.pendingKeyPar {
			name = st.pendingKey
		}
	case plans.FlowJSONName:
		if v[DimStructuredLike] >= 0.65 {
			st.proto.request.bodyRPC = st.proto.request.bodyRPC || st.proto.request.rpcMedia
		}
		loc, locIdx, name, container = LocBody, 2, text, httpJSON
		isIdent = !id.Bare
	case plans.FlowJSONString, plans.FlowJSONLiteral:
		if v[DimStructuredLike] >= 0.65 {
			st.proto.request.bodyRPC = st.proto.request.bodyRPC || st.proto.request.rpcMedia
		}
		loc, locIdx, container = LocBody, 2, httpJSON
		if keyEnd > 0 && keyStart >= 0 && keyStart <= keyEnd && keyEnd <= rawStart {
			name = unsafe.String(unsafe.SliceData(rawReq[keyStart:keyEnd]), keyEnd-keyStart)
		}
	case plans.FlowPartHeader, plans.FlowPartData:
		st.proto.request.upload = true
		st.proto.request.bodyUpload = true
		loc, locIdx, name, container = LocBody, 2, st.pendingPart, httpMultipart
	case plans.FlowBody, plans.FlowOpaque:
		loc, locIdx, name = LocBody, 2, "_body"
	default:
		return
	}

	b := &w.frame.batch
	if w.emitLim.MaxRegions > 0 && len(b.slots) >= w.emitLim.MaxRegions {
		b.stats.mark(HTTPFieldLimit)
		return
	}
	if w.emitLim.MaxBytes > 0 && w.budget.used+len(raw) > w.emitLim.MaxBytes {
		b.stats.mark(HTTPPayloadLimit)
		return
	}

	idx := len(b.slots)
	b.slots = append(b.slots, httpParamRef{loc: loc, name: name, value: text})
	if w.work != nil {
		b.rawSlices = append(b.rawSlices, raw)
	}
	truncated := status&(ragel.Pending|ragel.Partial|ragel.Overflow|ragel.Truncated) != 0
	m := w.views.appendFast(len(raw), container, isIdent, truncated, 0)
	if container == httpJSON {
		m.scope = int(id.ScopeID)
		if id.ScopeID != 0 {
			m.depth = 1
		}
	}
	if w.views.short != nil {
		if idx < httpShortGroupLimit {
			w.short.refs = b.slots
		} else {
			w.spillShortGroups(b.slots)
		}
	} else if w.views.useLarge {
		w.views.large.refs = b.slots
	}
	w.budget.used += len(raw)

	if isIdent {
		st.hasIdentifiers = true
		w.totals.identifiers++
		w.totals.identifierBytes += len(raw)
		m.shape, m.fit = fieldShape(v)
		m.risk = 0
		const score float32 = .01
		w.peak[locIdx] = max(w.peak[locIdx], score)
		if !truncated && w.canSparseSkip() {
			w.zeroSignalSkipped++
			w.zeroSignalBytes += len(raw)
			return
		}
		if slot, ok := w.identifiers.top.Offer(idx, score); ok {
			if slot == len(w.identifiers.fields) {
				w.identifiers.fields = append(w.identifiers.fields, identifierSlot{})
			}
			if delayed {
				skOff, skLen, _ := sketch.KeyRef()
				canDeferSlot := (zeroIdx >= 0 || trans == nil || transN <= 1) && (sketch.Width() == 0 || skLen > 0) && transN <= 65535
				if !canDeferSlot {
					finishFastDelayed(v, rollup, trans, transN, sketch)
					if specDirty != nil {
						*specDirty = true
					}
					if slot < len(w.fastIdentLate) {
						w.fastIdentLate[slot].active = false
					}
				} else {
					setFastDelayedSlot(&w.fastIdentLate, slot, fastDelayedSlot{
						zeroIdx:   zeroIdx,
						valSlot:   -1,
						sketchOff: skOff,
						sketchLen: skLen,
						width:     uint16(transN),
						active:    true,
						scalar:    false,
					})
				}
			} else if slot < len(w.fastIdentLate) {
				w.fastIdentLate[slot].active = false
			}
			copy(w.identifiers.fields[slot].prefix[:], v[:88])
			w.identifiers.fields[slot].window = win
		}
		return
	}

	w.totals.observeZeroAt(&w.views, idx, locIdx, loc, name, v)
	var baseScore float32
	if q := max(v[DimQuoteImbalance], v[DimWeirdWhitespace]); q > 0 {
		baseScore = 0.1 * q
	}
	score := baseScore
	if r := w.ranker; r != nil && len(r.trees) > 0 {
		if len(raw) == 0 && r.zeroSignalFast {
			score = r.emptyScore
		} else if delayed {
			if prob, ok := r.tryBandRankFiltered(v[:88], true, r.zeroBands); ok {
				score = regionPriority(prob, score)
			} else {
				if !r.canDeferSpectrum(v[:88]) {
					finishFastDelayed(v, rollup, trans, transN, sketch)
					if specDirty != nil {
						*specDirty = true
					}
					delayed = false
				}
				score = regionPriority(r.fullProbability(v[:88]), score)
			}
		} else if prob, ok := r.tryBandRankFiltered(v[:88], false, r.zeroBands); ok {
			score = regionPriority(prob, score)
		} else {
			score = regionPriority(r.fullProbability(v[:88]), score)
		}
	}

	w.peak[locIdx] = max(w.peak[locIdx], score)
	if w.canSparseSkip() && score < minHTTPValueRank && isCleanSparseZeroVector(v, id.Part, id.PropRole, truncated, markHit) {
		w.recordSparseZeroValue(loc, len(raw), m.shape, m.fit, v, win)
		return
	}
	if w.collectGlobal {
		if locIdx == 4 {
			w.activeCookieValues++
		}
		w.aggregate.shape.observeZeroRiskAt(&w.aggregate.evidence, &w.aggregate.hits, v, locIdx, baseScore, win, w.values.globalPeaks)
	}
	if w.context.active {
		if w.context.builder != nil || w.context.route != nil || w.context.telemetry.active {
			if w.context.builder != nil || w.context.route != nil {
				w.views.coldDirty = true
			}
			w.context.fieldAt(idx, b.slots[idx], m, v, score, nil)
		} else if w.context.screen {
			if score >= minHTTPValueRank {
				w.context.conflict = true
			}
			if truncated {
				w.context.conflict, w.context.unresolvedConflict, w.context.structuralConflict = true, true, true
			}
		}
	}
	slot, kept := w.top.Offer(idx, score)
	if kept {
		w.keptValues++
		if score < w.worstValueScore {
			w.worstValueScore = score
		}
		if slot == len(w.prefixes) {
			w.prefixes = append(w.prefixes, [88]float32{})
		}
		valSlot := -1
		if w.values.active {
			valSlot = w.values.reserve(slot, 0)
		}
		if delayed {
			skOff, skLen, _ := sketch.KeyRef()
			canDeferSlot := (zeroIdx >= 0 || trans == nil || transN <= 1) && (sketch.Width() == 0 || skLen > 0) && transN <= 65535
			if !canDeferSlot {
				finishFastDelayed(v, rollup, trans, transN, sketch)
				if specDirty != nil {
					*specDirty = true
				}
				if slot < len(w.fastTopLate) {
					w.fastTopLate[slot].active = false
				}
			} else {
				setFastDelayedSlot(&w.fastTopLate, slot, fastDelayedSlot{
					zeroIdx:   zeroIdx,
					valSlot:   int32(valSlot),
					sketchOff: skOff,
					sketchLen: skLen,
					width:     uint16(transN),
					active:    true,
					scalar:    false,
				})
			}
		} else if slot < len(w.fastTopLate) {
			w.fastTopLate[slot].active = false
		}
		copy(w.prefixes[slot][:], v[:88])
		if w.collectWindows {
			if slot == len(w.windows) {
				w.windows = append(w.windows, win)
			} else {
				w.windows[slot] = win
			}
		}
		if valSlot >= 0 {
			dst := &w.values.slots[valSlot]
			*dst = httpValueSlot{}
			valueOrigin{
				location: uint8(locIdx),
				form:     container == httpForm,
				json:     container == httpJSON,
				nonempty: len(raw) > 0,
				kind:     valueScalar,
			}.project(&dst.vector, (*[DimValuePath]float32)(v[:DimValuePath]), nil, nil)
		}
	}
}

func (w *HTTPRegionWorkspace) emitFastWithRisk(
	id ragel.FastFieldID,
	rawStart, rawEnd, keyStart, keyEnd int,
	status ragel.GrammarStatus,
	win ragel.SyntaxWindow,
	v *PVec2x,
	risk float32,
) {
	rawReq := w.emitReq
	raw := clampRawSlice(rawReq, rawStart, rawEnd)
	text := unsafe.String(unsafe.SliceData(raw), len(raw))
	st := &w.emitSt

	var (
		loc       ParamLocation
		locIdx    int
		name      string
		container uint8
	)
	switch id.Part {
	case plans.FlowHeaderValue:
		loc, locIdx = LocHeader, 3
		if int(id.Parent) == st.pendingHeaderPar {
			name = st.pendingHeader
		}
	case plans.FlowCookieValue:
		loc, locIdx = LocCookie, 4
		if int(id.Parent) == st.pendingKeyPar {
			name = st.pendingKey
		}
	default:
		return
	}

	b := &w.frame.batch
	if w.emitLim.MaxRegions > 0 && len(b.slots) >= w.emitLim.MaxRegions {
		b.stats.mark(HTTPFieldLimit)
		return
	}
	if w.emitLim.MaxBytes > 0 && w.budget.used+len(raw) > w.emitLim.MaxBytes {
		b.stats.mark(HTTPPayloadLimit)
		return
	}

	idx := len(b.slots)
	b.slots = append(b.slots, httpParamRef{loc: loc, name: name, value: text})
	if w.work != nil {
		b.rawSlices = append(b.rawSlices, raw)
	}
	truncated := status&(ragel.Pending|ragel.Partial|ragel.Overflow|ragel.Truncated) != 0
	m := w.views.appendFast(len(raw), container, false, truncated, 0)
	if container == httpJSON {
		m.scope = int(id.ScopeID)
		if id.ScopeID != 0 {
			m.depth = 1
		}
	}
	if w.views.short != nil {
		if idx < httpShortGroupLimit {
			w.short.refs = b.slots
		} else {
			w.spillShortGroups(b.slots)
		}
	} else if w.views.useLarge {
		w.views.large.refs = b.slots
	}
	w.budget.used += len(raw)

	shape, fit := fieldShape(v)
	w.totals.observeShapeAt(&w.views, idx, locIdx, loc, name, shape, fit, risk)
	score := httpRegionScore(v, risk)
	if w.collectGlobal {
		if locIdx == 4 {
			w.activeCookieValues++
		}
		w.aggregate.shape.observe(&w.aggregate.evidence, &w.aggregate.hits, v, loc, risk, score, win, w.values.globalPeaks)
	}
	score = rankFieldPrefix(w.ranker, v, score, nil, nil)
	w.peak[locIdx] = max(w.peak[locIdx], score)
	if w.context.active {
		if w.context.builder != nil || w.context.route != nil {
			w.views.coldDirty = true
		}
		m.admitKey(name)
		w.context.fieldAt(idx, b.slots[idx], m, v, score, nil)
	}
	slot, kept := w.top.Offer(idx, score)
	if kept {
		if slot < len(w.fastTopLate) {
			w.fastTopLate[slot].active = false
		}
		w.keptValues++
		if score < w.worstValueScore {
			w.worstValueScore = score
		}
		if slot == len(w.prefixes) {
			w.prefixes = append(w.prefixes, [88]float32{})
		}
		copy(w.prefixes[slot][:], v[:88])
		if w.collectWindows {
			if slot == len(w.windows) {
				w.windows = append(w.windows, win)
			} else {
				w.windows[slot] = win
			}
		}
		if w.values.active {
			if valSlot := w.values.reserve(slot, risk); valSlot >= 0 {
				dst := &w.values.slots[valSlot]
				*dst = httpValueSlot{}
				valueOrigin{
					location: uint8(locIdx),
					form:     false,
					json:     false,
					nonempty: len(raw) > 0,
					kind:     valueScalar,
				}.project(&dst.vector, (*[DimValuePath]float32)(v[:DimValuePath]), nil, nil)
			}
		}
	}
}
