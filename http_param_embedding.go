package secvec

import (
	"math"
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans/cookie"
)

// HTTPParamVector is the request-only field embedding. Dimensions 0..87
// are the exact payload prefix of the corresponding ParamSlot.Vec2x.
// Dimensions 88..127 have a separate schema for HTTPParamModel. Existing
// payload and whole-flow models continue to use their original vectors.
type HTTPParamVector [DimPVec2x]float32

const (
	DimHTTPParamPresent = 88 + iota
	DimHTTPParamPath
	DimHTTPParamQuery
	DimHTTPParamBody
	DimHTTPParamHeader
	DimHTTPParamCookie
	DimHTTPParamRole           // normalized enum, use Role()
	DimHTTPParamRoleConfidence // heuristic, not a calibrated probability

	DimHTTPParamShapeFit       // maximum existing data-type purity
	DimHTTPParamComplete       // intact field/container boundaries, not schema validation
	DimHTTPParamEncodingFit    // fraction of percent signs accounted for by URL escapes
	DimHTTPParamDecodeDepth    // saturated at four layers
	DimHTTPParamTypeStable     // same broad character class after inline decoding
	DimHTTPParamResidualEscape // percent marker still present after decoding
	DimHTTPParamDepth          // container depth, saturated at eight
	DimHTTPParamRoleFit        // value shape appropriate for the role

	DimHTTPParamCount // log-normalized retained field count
	DimHTTPParamLocationShare
	DimHTTPParamRepeated // same location, parent and key
	DimHTTPParamRepeatedTypeConflict
	DimHTTPParamRelativeRisk // positive excess over mean of other fields
	DimHTTPParamPeerRisk     // maximum other-field primitive activation
	DimHTTPParamRouteFit     // role supported by endpoint context
	DimHTTPParamIncomplete   // field or collection was truncated, sampled or skipped

	DimHTTPParamRisk           // own primitive activation
	DimHTTPParamFamilyCount    // independent active primitive groups, saturated at four
	DimHTTPParamTrackAgreement // Jaccard similarity of non-empty raw and decoded categories
	DimHTTPParamBoundaryIssue
	DimHTTPParamContainerConflict
	DimHTTPParamBenignStructure
	DimHTTPParamRoleRisk // risk evidence specific to the expected value type
	DimHTTPParamProtocolAnomaly
	DimHTTPParamSketchStart // eight signed normalized buckets, no field values
)

// HTTPParamRole is a coarse semantic hint. Roles never suppress a verdict.
type HTTPParamRole uint8

const (
	HTTPRoleUnknown HTTPParamRole = iota
	HTTPRoleIdentifier
	HTTPRoleNumber
	HTTPRoleToken
	HTTPRoleCredential
	HTTPRoleURL
	HTTPRoleText
	HTTPRoleDocument
	HTTPRoleFile
	HTTPRoleMetadata
)

// Role returns the semantic hint encoded in the request-only view.
func (v *HTTPParamVector) Role() HTTPParamRole {
	return HTTPParamRole(v[DimHTTPParamRole]*float32(HTTPRoleMetadata) + 0.5)
}

// DissectHTTPParamsInto returns the value view in original parameter
// order. For example, punctuation in a query key cannot change the
// numeric features of its value. Slices are valid until workspace reuse.
// A nil workspace yields owned storage.
func DissectHTTPParamsInto(rawReq, rawResp []byte, ws *FlowWorkspace) (*FlowDissection, []HTTPParamVector) {
	return dissectParameters(rawReq, rawResp, ws, valueParameter)
}

// DissectHTTPModelParamsInto returns the trained HTTPParamModel view.
// The plan can select a complete assignment or a reduced document.
// The slot prefix then describes that selection. Name and Value still
// preserve their separate wire spellings. Lifetime follows DissectHTTPParamsInto.
func DissectHTTPModelParamsInto(rawReq, rawResp []byte, ws *FlowWorkspace) (*FlowDissection, []HTTPParamVector) {
	return dissectParameters(rawReq, rawResp, ws, modelParameter)
}

// The paired consumer additionally retains the independent value for
// the request cascade. It never submits a parameter a second time.
type parameterSource uint8

const (
	valueParameter parameterSource = iota
	modelParameter
	pairedParameter
)

func dissectParameters(rawReq, rawResp []byte, ws *FlowWorkspace, source parameterSource) (*FlowDissection, []HTTPParamVector) {
	if ws == nil {
		ws = new(FlowWorkspace)
	}
	v := &ws.views
	v.source = source
	v.fields = v.fields[:0]
	v.out = v.out[:0]
	ws.scratch.batch.views = v
	fd := DissectHTTPInto(rawReq, rawResp, ws)
	ws.scratch.batch.views = nil
	v.source = valueParameter
	return fd, v.out
}

// EmbedHTTPParams2x returns owned per-parameter embeddings in dissection order.
func EmbedHTTPParams2x(rawReq []byte) []HTTPParamVector {
	_, out := DissectHTTPParamsInto(rawReq, nil, nil)
	return out
}

const (
	httpOpaque uint8 = iota
	httpForm
	httpJSON
	httpRPC
	httpMultipart
	httpEmbeddedParts
)

// A bounded stack tracks the structural parent without storing JSON paths
// or including a leaf value in the route sketch. Use the object offset only
// for within-request grouping so array items do not look like duplicate keys.
type jsonScope struct {
	typeStart  int
	linkedKeys uint8
	schema     bool
	binding    uint8 // one-based index of an optional variables object
	operations uint8 // query/operation name presence, even for nulls
	message    uint8 // exact root messages path, independent of route hashes
	keys       uint8 // saturating direct key count for a message or text part
	typeSlot   int
	delimiter  byte
	parent     uint64
	offset     int
}

type businessAliasKey struct {
	location ParamLocation
	name     string
}

// Only the optional business observer requests this index. The framer
// records coordinates, even for nulls and duplicate keys which need not
// produce slots. Validation happens after all siblings are available.
type httpVariableIndex struct {
	sets      [32]httpVariableSet
	n         int
	limited   bool
	duplicate bool
	aliases   map[businessAliasKey]string
}

type httpVariableSet struct {
	owner, object, first int
	document             uint32
	members              uint8
}

func (v *httpVariableIndex) key(scope *jsonScope, name []byte, current *httpFieldMeta) {
	if scope.binding != 0 {
		s := &v.sets[scope.binding-1]
		if s.members < 255 {
			s.members++
		}
	}
	// A later null or empty object can shadow an earlier binding
	// without emitting a value slot. Check each object independently.
	role := name
	if len(v.aliases) != 0 && len(name) <= 128 {
		if alias := v.aliases[businessAliasKey{LocBody, string(name)}]; alias != "" {
			role = []byte(alias)
		}
	}
	var bit uint8
	switch {
	case httpEqualFold(role, "query"):
		bit = 1
	case httpEqualFold(role, "operationName"), httpEqualFold(role, "operation_name"):
		bit = 2
	}
	if scope.operations&bit != 0 {
		v.duplicate = true
	}
	scope.operations |= bit
	if string(name) != "variables" {
		return
	}
	if v.n == len(v.sets) {
		v.limited = true
		return
	}
	v.sets[v.n] = httpVariableSet{owner: current.scope, document: current.document}
	v.n++
}

func jsonParent(parent uint64, key []byte, kind byte) uint64 {
	h := parent ^ 0xcbf29ce484222325
	for _, c := range key {
		h = (h ^ uint64(c)) * 0x100000001b3
	}
	return (h ^ uint64(kind)) * 0x100000001b3
}

const (
	httpValueOnly uint8 = iota
	httpNameOnly
	httpPair
)

type httpFieldMeta struct {
	assignment                                     int // one-based trained spelling for the parameter model
	committedProjection, repeatsProjection         bool
	cookieRoleFlags                                uint32 // unmodified, wider role proof pending role selection
	projectionID                                   int    // one-based, detached field in this message
	headerRef                                      uint32
	rpcField                                       bool
	protocolID                                     uint16 // committed original value, never a decoded or unfolded alias
	reqHeaderID                                    uint16 // static RequestHeaderPlan ID when emitted by HTTP framing
	staticHeaderSlot                               uint8  // lazy-cached static header table slot (1-based; 255 = unknown custom)
	keyFacts                                       httpKeyFacts
	nameBinding                                    bindingRole
	nameUses                                       keyUses
	cookieName                                     cookieplan.NameFacts
	cookieProjection                               byte
	cookieHead                                     cookieLeadFacts
	island                                         fieldIsland
	identifier, filename, formPlus, escapedLetters bool
	dotQuote, privateSyntax, unfolded, pagePart    bool
	fileContent, fastScalar, terminalCommand       bool
	cookieFragment                                 bool
	argument                                       ragel.SyntaxLanguage
	component, envelope                            uint8
	layoutEscapes                                  uint16
	document                                       uint32 // first slot of this JSON frame or part
	reportEntry                                    int    // one-based entry ordinal, shared by nested failure data
	observed                                       segmentFlags
	quotedRecord, markdown, plainText, textPair    bool
	linkedTypes, extraCopies                       uint8
	literal, querySeparator, policyList            bool
	versionEscapes                                 uint8
	encodedLabels, eventCandidate                  bool
	boundEvent, historyURL, benignSerialized       bool
	benignUnsignedJWT, cleanBareResource           bool
	navigationTarget, closedSearch                 bool
	inputRole, pendingLayer                        uint8
	wireForm, normCookieForm, rawTags              uint16
	rawRecord, normRecord, labelRecord             uint8
	noEncodedProof                                 bool // only for the complete, unmodified raw value
	businessScalar                                 byte // initial byte of a scalar, '.' for fraction/exponent, zero for strings
	cookieObject                                   byte // one-layer literal and space facts on a complete Cookie value
	scope                                          int
	rawWidth                                       int
	valueWidth                                     int
	sameRawValue                                   bool
	prePairEq                                      bool
	preFilenameBeh                                 uint8
	preFilenameTr                                  uint8
	preFilenameCleanBeh                            uint8
	preCleanHdr                                    uint8
	preHPPNamedBeh                                 uint8
	preHPPNamedTr                                  uint8
	prePathPeelBeh                                 uint8
	businessVeto                                   uint8
	preFoldedSQL                                   bool
	preFoldedStart                                 uint32
	preFoldedEnd                                   uint32
	preCleanFlags                                  uint32
	parent                                         uint64
	depth                                          int
	container                                      uint8
	truncated, overflow, broken, conflict          bool
	noTrack, unstable, residual                    bool
	invalidEscapes, agreement                      float32
	layers, shape, copies                          uint8
	fit, risk                                      float32
	decision                                       httpFieldDecision
}

// Keep the scan plan and capture in sync. Only intact value fields can
// enter the semantic model. Native syntax evidence still applies to every
// retained field, including identifiers and combined name=value spans.
const (
	preCleanStdHdr uint32 = 1 << iota
	preCleanETag
	preCleanClientHintShort
	preCleanHeaderUserAgent
	preCleanHeaderAccept
	preCleanHeaderAcceptLang
	preCleanHeaderClientHint
	preCleanCookieWireToken
	preCleanCookieDollar
	preCleanCookieEyJCookie
	preCleanCookieEyJArg
	preCleanCookieEyJHeader
	preCleanJavaLogMention
	preCleanPathInterrupted
	preCleanProtoKey
	preCleanFilenameLaunch
	preCleanFilenamePercent
	preCleanFilenameChecked
	preCleanSlashOrHTTP
	preCleanCookieEyJPrefix
	preCleanPathEncodedCand
	preCleanQueryBodyEncCand
	preCleanScannedTags
	preCleanHdrActionablePct
)

func (a *httpFieldMeta) semanticValue() bool {
	return a.component == httpValueOnly && !a.identifier && !a.broken && !a.conflict &&
		!a.overflow && !a.truncated && !a.unfolded && !a.noTrack
}

func isFullFieldScanMeta(rawWidth int, f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats) bool {
	if st == nil || rawWidth <= 0 || st.BytesTotal != rawWidth {
		return false
	}
	if m != nil && m.container == httpJSON {
		return len(f.value) > 0 && len(f.value) <= rawWidth
	}
	return rawWidth == len(f.value)
}

func wholeScalarFieldMeta(rawWidth int, f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats) bool {
	if !m.semanticValue() || m.filename || m.fileContent || !isFullFieldScanMeta(rawWidth, f, m, st) {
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

func wholeHTTPArgumentMeta(rawWidth int, f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats) bool {
	return m.invalidEscapes == 0 && wholeScalarFieldMeta(rawWidth, f, m, st)
}

func completeFormPairMeta(rawWidth int, f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats) bool {
	return m.component == httpPair && !m.unfolded && (f.loc == LocQuery || f.loc == LocBody && m.container == httpForm) &&
		rawWidth > 0 && st.BytesTotal == rawWidth && rawWidth == len(f.name)+1+len(f.value) && m.prePairEq
}

type httpParamViews struct {
	source     parameterSource
	references []referenceColumn
	cookieMask [48][2]uint64
	index      httpGroupIndex
	short      *httpShortGroups
	fields     []httpFieldMeta
	out        []HTTPParamVector
	groups     map[httpGroup]httpGroupStats
}

// Small requests use field indices in place of a general-purpose map.
// Links are one-based. A bucket only narrows the search, and equality
// uses the same four components as httpGroup. The cap bounds a collision
// chain even when every name has the same spelling at its ends.
const httpShortGroupLimit = 64

type httpShortGroups struct {
	refs     []httpParamRef
	groupFor [httpShortGroupLimit]uint8
	first    [httpShortGroupLimit]uint8
	entries  [httpShortGroupLimit]shortGroupEntry
}

type shortGroupEntry struct {
	next  uint8
	stats httpGroupStats
}

func shortGroupBucket(m *httpFieldMeta, name string) uint8 {
	h := len(name) + m.scope + int(m.parent)
	if len(name) > 0 {
		h += int(name[0])*23 + int(name[len(name)-1])
	}
	return uint8(h & (httpShortGroupLimit - 1))
}

func (s *httpShortGroups) entry(w *httpParamViews, i int) uint8 {
	x, m := &s.refs[i], &w.fields[i]
	for pos := s.first[shortGroupBucket(m, x.name)]; pos != 0; {
		j := pos - 1
		y, n := &s.refs[j], &w.fields[j]
		if m.scope == n.scope && m.parent == n.parent && x.loc == y.loc && x.name == y.name {
			return pos
		}
		pos = s.entries[j].next
	}
	return 0
}

type httpGroup struct {
	scope  int
	name   string
	parent uint64
	loc    ParamLocation
}
type httpGroupStats struct {
	shape              uint8
	repeated, conflict bool
}

// The feature projection owns the policy for depth, category agreement
// and type changes. Both the region and single-lane adapters produce the
// same value result and never retain a scratch or an input slice.
func (f *httpFieldMeta) capture(v ragel.ViewRelation) {
	if v.PercentSigns > 0 {
		f.invalidEscapes = 1 - clamp01(float64(v.URLBytes/3)/float64(v.PercentSigns))
	}
	if !v.Active {
		return
	}
	f.layers = uint8(min(4, max(1, v.Depth)))
	f.residual = v.Residual
	a, b := v.Raw, v.Decoded
	f.unstable = charType(a.Width, a.Digits, a.Letters, a.Slashes, a.Spaces) != charType(b.Width, b.Digits, b.Letters, b.Slashes, b.Spaces)
	if v.Union > 0 {
		f.agreement = float32(v.Shared) / float32(v.Union)
	}
}

func charType(n, digits, letters, slashes, spaces int) uint8 {
	switch {
	case n == 0:
		return 0
	case n == digits:
		return 1
	case n == letters+digits:
		return 2
	case slashes != 0:
		return 3
	case spaces != 0:
		return 4
	default:
		return 5
	}
}

func httpBit(ok bool) float32 {
	if ok {
		return 1
	}
	return 0
}

func fieldShape(v *PVec2x) (uint8, float32) {
	var shape uint8
	var fit float32
	for i := DimNumericPurity; i <= DimNaturalTextLike; i++ {
		if v[i] > fit {
			fit = v[i]
			shape = uint8(i + 1)
		}
	}
	return shape, fit
}

func assignFieldRole(named HTTPParamRole, loc ParamLocation, shape uint8, fit float32) (HTTPParamRole, float32) {
	if named != HTTPRoleUnknown {
		return named, 1
	}
	if loc == LocHeader {
		return HTTPRoleMetadata, 0.8
	}
	if loc == LocCookie {
		return HTTPRoleMetadata, 0.6
	}
	if loc == LocPath {
		return HTTPRoleIdentifier, 0.75
	}
	if fit < 0.65 {
		return HTTPRoleUnknown, 0
	}
	roles := [8]HTTPParamRole{0, HTTPRoleNumber, HTTPRoleIdentifier, HTTPRoleToken, HTTPRoleToken, HTTPRoleDocument, HTTPRoleURL, HTTPRoleText}
	return roles[shape], fit * 0.5
}

func roleEvidence(role HTTPParamRole, v *[88]float32, hb *[40]float32) (fit, route, risk float32) {
	switch role {
	case HTTPRoleCredential, HTTPRoleToken:
		fit = max(v[DimHashLike], v[DimB64JWTLike], v[DimAlphaIdentPurity], v[DimNumericPurity])
		route = hb[Dim2xHTTPIsAuthLogin-88]
		risk = v[Dim2xSubAuthJWTTamper]
	case HTTPRoleURL:
		fit = max(v[DimURIPathLike], v[Dim2xSuppressSafeURI])
		route = hb[Dim2xHTTPIsWebhookRPC-88]
		risk = max(v[Dim2xSubURLAuthorityRisk], v[Dim2xSubOpenRedirect], v[DimPrimPathTraversal])
	case HTTPRoleDocument:
		fit = max(v[DimStructuredLike], v[Dim2xSuppressCleanStruct])
		route = hb[Dim2xHTTPIsWebhookRPC-88]
		risk = max(v[DimPrimDeserMagic], v[Dim2xFormatProtoAnomaly], v[DimPrimXXEEntity])
	case HTTPRoleFile:
		fit = max(v[DimURIPathLike], v[DimAlphaIdentPurity])
		route = hb[Dim2xHTTPIsUpload-88]
		risk = max(v[DimPrimPathTraversal], v[DimPrimSensitivePath])
	case HTTPRoleText:
		fit = max(v[DimNaturalTextLike], v[DimAlphaIdentPurity], v[Dim2xSuppressProse])
		risk = max(v[Dim2xSubXSSBreakout], v[Dim2xSubXSSDOMSink])
	case HTTPRoleMetadata:
		fit = max(v[DimB64JWTLike], v[DimHashLike], v[DimAlphaIdentPurity], v[DimNumericPurity], v[Dim2xSuppressCleanStruct])
		risk = v[Dim2xSubCRLFHeaderSplit]
	case HTTPRoleNumber, HTTPRoleIdentifier:
		fit = v[DimNumericPurity]
		if role == HTTPRoleIdentifier {
			fit = max(fit, v[DimAlphaIdentPurity], v[DimHashLike])
		}
		route = hb[Dim2xHTTPIsBulkExport-88]
		risk = max(v[DimPrimTautology], v[Dim2xSubSQLiUnionStack], v[Dim2xSubSQLiTimeError])
	}
	return
}

// Count distinct families, grouping related primary primitives together.
func fieldFamilies(v *[88]float32) float32 {
	families := [16]uint8{0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 5, 6, 7, 8, 9, 10}
	var mask uint16
	for i, f := range families {
		if v[DimPrimSQLDML+i] > 0 {
			mask |= 1 << f
		}
	}
	return float32(min(4, bits.OnesCount16(mask))) / 4
}

// Pool context across all scanned fields, even if only a few vectors
// survive selection. A field's features must not depend on the requested K.
type httpFieldTotals struct {
	groups                       int
	identifiers, identifierBytes int
	counts                       [5]int
	first, second                float32
	sum                          float64
	typeConflict                 bool
}

func (t *httpFieldTotals) observe(w *httpParamViews, i int, loc ParamLocation, name string, v *PVec2x, risk float32) {
	shape, fit := fieldShape(v)
	t.observeShape(w, i, loc, name, shape, fit, risk)
}

func (t *httpFieldTotals) observeShape(w *httpParamViews, i int, loc ParamLocation, name string, shape uint8, fit, risk float32) {
	t.counts[locationIndex(loc)]++
	t.sum += float64(risk)
	if risk >= t.first {
		t.second, t.first = t.first, risk
	} else if risk > t.second {
		t.second = risk
	}
	m := &w.fields[i]
	m.shape, m.fit = shape, fit
	m.risk = risk
	if s := w.short; s != nil {
		slot := s.entry(w, i)
		if slot == 0 {
			slot = uint8(i + 1)
			t.groups++
			h := shortGroupBucket(m, name)
			s.entries[i] = shortGroupEntry{s.first[h], httpGroupStats{shape: m.shape}}
			s.first[h] = slot
		} else {
			g := &s.entries[slot-1].stats
			g.repeated = true
			g.conflict = g.conflict || g.shape != m.shape
			g.shape = m.shape
			t.typeConflict = t.typeConflict || g.conflict
		}
		s.groupFor[i] = slot
		return
	}
	if s := &w.index; s.rows != nil {
		slot, seen := s.find(w, i, true)
		s.rows[i].owner = slot
		if slot != 0 {
			g := &s.rows[slot-1].stats
			if !seen {
				t.groups++
			}
			g.conflict = g.conflict || seen && g.shape != m.shape
			t.typeConflict = t.typeConflict || g.conflict
			g.shape, g.repeated = m.shape, seen
			return
		}
		if w.groups == nil {
			w.groups = make(map[httpGroup]httpGroupStats)
		}
	}
	group := httpGroup{m.scope, name, m.parent, loc}
	g, seen := w.groups[group]
	if !seen {
		t.groups++
	}
	g.conflict = g.conflict || (seen && m.shape != g.shape)
	t.typeConflict = t.typeConflict || g.conflict
	g.shape, g.repeated = m.shape, seen
	w.groups[group] = g
}

func (t *httpFieldTotals) finish(w *httpParamViews, i int, p *ParamSlot, hb *[40]float32, batch *httpParamBatch, route *httpTokenSketch, count float32, out *HTTPParamVector) {
	f := httpParamRef{loc: p.Location, name: p.Name}
	t.finishPrefix(w, i, &f, (*[88]float32)(w.sourceVector(batch, i, p)[:88]), hb, batch, route, count, out)
}

// Both legacy slots and retained regions already own the same 88
// payload coordinates. Materialize them directly into the final vector.
func (t *httpFieldTotals) finishPrefix(w *httpParamViews, i int, f *httpParamRef, v *[88]float32, hb *[40]float32, batch *httpParamBatch, route *httpTokenSketch, count float32, out *HTTPParamVector) {
	stats := &batch.stats
	m := &w.fields[i]
	copy(out[:88], v[:88])
	clear(out[88:])
	loc := locationIndex(f.loc)

	out[DimHTTPParamPresent] = 1
	out[DimHTTPParamPath+loc] = 1
	role, confidence := assignFieldRole(m.keyFacts.role, f.loc, m.shape, m.fit)
	out[DimHTTPParamRole] = float32(role) / float32(HTTPRoleMetadata)
	out[DimHTTPParamRoleConfidence] = confidence
	out[DimHTTPParamShapeFit] = m.fit
	out[DimHTTPParamComplete] = httpBit(!m.truncated && !m.broken)
	if !m.noTrack {
		out[DimHTTPParamEncodingFit] = 1 - m.invalidEscapes
		out[DimHTTPParamTypeStable] = httpBit(!m.unstable)
		out[DimHTTPParamDecodeDepth] = float32(m.layers) / 4
		out[DimHTTPParamResidualEscape] = httpBit(m.residual)
		out[DimHTTPParamTrackAgreement] = m.agreement
	}
	out[DimHTTPParamDepth] = float32(min(m.depth, 8)) / 8
	out[DimHTTPParamRoleFit], out[DimHTTPParamRouteFit], out[DimHTTPParamRoleRisk] = roleEvidence(role, v, hb)
	out[DimHTTPParamIncomplete] = httpBit(m.truncated || m.overflow || m.noTrack || m.broken || batch.budget[loc].partial || (f.loc == LocCookie && stats.FilteredCookies > 0) || (f.loc == LocBody && stats.Incomplete))
	risk := m.risk
	out[DimHTTPParamRisk] = risk
	out[DimHTTPParamFamilyCount] = fieldFamilies(v)
	out[DimHTTPParamBoundaryIssue] = max(httpBit(m.broken), v[DimQuoteImbalance], v[Dim2xSubCRLFHeaderSplit])
	out[DimHTTPParamContainerConflict] = httpBit(m.conflict)
	out[DimHTTPParamBenignStructure] = max(v[Dim2xSuppressCleanStruct], v[Dim2xSuppressSafeURI], v[Dim2xSuppressProse], v[Dim2xSuppressArticleHTML])
	out[DimHTTPParamProtocolAnomaly] = hb[Dim2xHTTPWAFBypassHdr-88]
	if route != nil {
		sketch := *route
		sketch.recordHash(m.keyFacts.hash)
		if m.parent != 0 {
			sketch.recordHash(m.parent)
		}
		sketch.recordHash(0x100 + uint64(loc))
		sketch.recordHash(0x200 + uint64(role))
		// The trained sketch describes the framing, not the authority of
		// the enclosing media type. Embedded records use the same delimiters.
		container := m.container
		if container == httpEmbeddedParts {
			container = httpMultipart
		}
		sketch.recordHash(0x300 + uint64(container))
		sketch.finish(out[DimHTTPParamSketchStart:])
	}
	n := max(1, len(w.fields)-t.identifiers)
	out[DimHTTPParamCount] = count
	out[DimHTTPParamLocationShare] = float32(t.counts[loc]) / float32(n)
	var g httpGroupStats
	if s := w.short; s != nil {
		slot := s.groupFor[i]
		// Names are never counted as values. Match them against the
		// completed groups without reading an index from a prior request.
		if m.identifier {
			slot = s.entry(w, i)
		}
		if slot != 0 {
			g = s.entries[slot-1].stats
		}
	} else {
		var slot uint32
		if s := &w.index; s.rows != nil {
			slot = s.rows[i].owner
			if m.identifier {
				slot, _ = s.find(w, i, false)
			}
		}
		if slot != 0 {
			g = w.index.rows[slot-1].stats
		} else {
			g = w.groups[httpGroup{m.scope, f.name, m.parent, f.loc}]
		}
	}
	out[DimHTTPParamRepeated] = httpBit(g.repeated)
	out[DimHTTPParamRepeatedTypeConflict] = httpBit(g.conflict)
	if n > 1 {
		out[DimHTTPParamRelativeRisk] = clamp01(float64(risk) - (t.sum-float64(risk))/float64(n-1))
		out[DimHTTPParamPeerRisk] = t.first
		if risk == t.first {
			out[DimHTTPParamPeerRisk] = t.second
		}
	}
}

func httpFieldCount(n int) float32 {
	return clamp01(math.Log1p(float64(n)) / math.Log1p(256))
}

func (w *httpParamViews) sourceVector(b *httpParamBatch, i int, p *ParamSlot) *PVec2x {
	if w.source == pairedParameter {
		return b.pool.get(b.pool.direct, i, &p.Vec2x)
	}
	return &p.Vec2x
}

func (w *httpParamViews) build(fd *FlowDissection, hb *[40]float32, batch *httpParamBatch) {
	n := len(fd.Params)
	if n == 0 {
		return
	}
	if cap(w.out) < n {
		w.out = make([]HTTPParamVector, n)
	} else {
		w.out = w.out[:n]
	}
	if w.groups == nil {
		w.groups = make(map[httpGroup]httpGroupStats, n)
	}
	var totals httpFieldTotals
	for i := range fd.Params {
		p := &fd.Params[i]
		v := w.sourceVector(batch, i, p)
		totals.observe(w, i, p.Location, p.Name, v, maxParamSlotAttack(v))
	}
	var route httpTokenSketch
	route.addPrefixStr("R:", fd.EndpointTemplate)
	count := httpFieldCount(n)
	for i := range fd.Params {
		totals.finish(w, i, &fd.Params[i], hb, batch, &route, count, &w.out[i])
	}
	clear(w.groups)
}
