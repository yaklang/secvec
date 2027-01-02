package secvec

import (
	"github.com/yaklang/secvec/plans/cookie"
	"math"
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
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
	arrayName  jsonKeyReceipt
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
	aliases   map[businessAliasKey]httpKeyFacts
}

// Resolve a configured alias once at admission. The stored target was
// classified at profile construction and never replaces physical identity.
func (b *httpParamBatch) admitName(meta *httpFieldMeta, loc ParamLocation, name string) {
	meta.admitKey(name)
	if b.regions != nil && b.regions.business != nil {
		b.regions.business.bindAlias(&meta.keyFacts, loc, name)
	}
}

func (v *httpVariableIndex) bindAlias(k *httpKeyFacts, loc ParamLocation, name string) {
	if k.aliasChecked || len(v.aliases) == 0 || len(name) > 128 {
		return
	}
	k.aliasChecked = true
	if a, ok := v.aliases[businessAliasKey{loc, name}]; ok {
		k.business = k.business.WithRelation(a.business)
		k.businessRole = a.role
	}
}

type httpVariableSet struct {
	owner, object, first int
	document             uint32
	members              uint8
}

func (v *httpVariableIndex) key(scope *jsonScope, key httpKeyFacts, current *httpFieldMeta) {
	if scope.binding != 0 {
		s := &v.sets[scope.binding-1]
		if s.members < 255 {
			s.members++
		}
	}
	// A later null or empty object can shadow an earlier binding
	// without emitting a value slot. Check each object independently.
	var bit uint8
	switch key.business.Index() {
	case 14:
		bit = 1
	case 15:
		bit = 2
	}
	if scope.operations&bit != 0 {
		v.duplicate = true
	}
	scope.operations |= bit
	if !key.business.Variables() {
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
	// Hot fields packed into cache line 0 (touched on every emitted field).
	rawWidth              int
	parent                uint64
	scope                 int
	depth                 int
	fit, risk             float32
	container, shape      uint8
	component             uint8
	identifier, truncated bool
	coldDirty             bool

	// Cold fields (zeroed on reuse only when coldDirty is true).
	overflow, broken, conflict          bool
	noTrack, unstable, residual         bool
	benignSerialized, benignUnsignedJWT bool
	encodedLabels, dotQuote             bool
	invalidEscapes, agreement           float32
	layers, copies                      uint8

	assignment                             int // one-based trained spelling for the parameter model
	committedProjection, repeatsProjection bool
	cookieRoleFlags                        uint32 // unmodified, wider role proof pending role selection
	projectionID                           int    // one-based, detached field in this message
	headerRef                              uint32
	rpcField                               bool
	protocolID                             uint16 // committed original value, never a decoded or unfolded alias
	reqHeaderID                            uint16 // static RequestHeaderPlan ID when emitted by HTTP framing
	staticHeaderSlot                       uint8  // lazy-cached static header table slot (1-based; 255 = unknown custom)
	keyFacts                               httpKeyFacts
	selectionStart                         bool
	nameBinding                            bindingRole
	nameUses                               keyUses
	cookieName                             cookieplan.NameFacts
	cookieProjection                       byte
	cookieHead                             cookieLeadFacts
	island                                 fieldIsland
	filename, formPlus, escapedLetters     bool
	// Physical part structure is a model input even in a text example.
	// It cannot authorize file-specific behavior or change field attribution.
	partShape                                   modelPartShape
	privateSyntax, unfolded, pagePart           bool
	fileContent, fastScalar, terminalCommand    bool
	cookieFragment                              bool
	argument                                    ragel.SyntaxLanguage
	envelope                                    uint8
	layoutEscapes                               uint16
	document                                    uint32 // first slot of this JSON frame or part
	reportEntry                                 int    // one-based entry ordinal, shared by nested failure data
	observed                                    segmentFlags
	quotedRecord, markdown, plainText, textPair bool
	linkedTypes, extraCopies                    uint8
	literal, querySeparator, policyList         bool
	versionEscapes                              uint8
	eventCandidate                              bool
	boundEvent, historyURL                      bool
	cleanBareResource                           bool
	navigationTarget, closedSearch              bool
	inputRole, pendingLayer                     uint8
	wireForm, normCookieForm, rawTags           uint16
	rawRecord, normRecord, labelRecord          uint8
	noEncodedProof                              bool // only for the complete, unmodified raw value
	businessScalar                              byte // initial byte of a scalar, '.' for fraction/exponent, zero for strings
	cookieObject                                byte // one-layer literal and space facts on a complete Cookie value
	valueWidth                                  int
	sameRawValue                                bool
	prePairEq                                   bool
	preFilenameBeh                              uint8
	preFilenameTr                               uint8
	preFilenameCleanBeh                         uint8
	preCleanHdr                                 uint8
	preHPPNamedBeh                              uint8
	preHPPNamedTr                               uint8
	prePathPeelBeh                              uint8
	businessVeto                                uint8

	sourcePatch    *ragel.SpellingPatch
	preFoldedStart uint32
	preFoldedEnd   uint32
	preCleanFlags  uint32
	decision       httpFieldDecision
}

func (a *httpFieldMeta) semanticValue() bool {
	return a.component == httpValueOnly && !a.identifier && !a.broken && !a.conflict &&
		!a.overflow && !a.truncated && !a.unfolded && !a.noTrack
}

type httpParamViews struct {
	transaction *httpFlowEvidence
	snapshot    bool
	observed    []HTTPParamFacts
	source      parameterSource
	references  []referenceColumn
	cookieMask  [48][2]uint64
	index       httpGroupIndex
	short       *httpShortGroups
	large       httpLargeGroups
	useLarge    bool
	coldDirty   bool
	fields      []httpFieldMeta
	out         []HTTPParamVector
	groups      map[httpGroup]httpGroupStats
}

// httpLargeGroups replaces map[httpGroup]httpGroupStats when a request spills
// past httpShortGroupLimit, using a generation-stamped bucket array for O(1)
// reset across requests without map allocation or runtime.mapassign overhead.
type httpLargeGroups struct {
	gen      uint32
	mask     uint32
	refs     []httpParamRef
	buckets  []largeGroupBucket
	entries  []largeGroupEntry
	groupFor []uint32
}

type largeGroupBucket struct {
	head uint32
	gen  uint32
}

type largeGroupEntry struct {
	next  uint32
	stats httpGroupStats
}

func (lg *httpLargeGroups) begin(refs []httpParamRef, minBuckets int) {
	lg.gen++
	if lg.gen == 0 {
		clear(lg.buckets)
		lg.gen = 1
	}
	need := 256
	for need < minBuckets {
		need <<= 1
	}
	if len(lg.buckets) < need {
		lg.buckets = make([]largeGroupBucket, need)
		lg.gen = 1
	}
	lg.mask = uint32(len(lg.buckets) - 1)
	lg.refs = refs
}

func (lg *httpLargeGroups) grow(w *httpParamViews, count int) {
	newCap := len(lg.buckets) << 1
	if newCap < 256 {
		newCap = 256
	}
	lg.buckets = make([]largeGroupBucket, newCap)
	lg.gen = 1
	lg.mask = uint32(newCap - 1)
	refs := lg.refs
	fields := w.fields
	for i := 0; i < count; i++ {
		if !fields[i].identifier && lg.groupFor[i] == uint32(i+1) {
			b := &lg.buckets[largeGroupHash(&fields[i], refs[i].name)&lg.mask]
			if b.gen != lg.gen {
				b.gen = lg.gen
				b.head = 0
			}
			lg.entries[i].next = b.head
			b.head = uint32(i + 1)
		}
	}
}

func largeGroupHash(m *httpFieldMeta, name string) uint32 {
	h := uint64(len(name))*0x9e3779b97f4a7c15 ^ m.parent ^ uint64(m.scope)*0xbf58476d1ce4e5b9
	if n := len(name); n > 0 {
		h ^= uint64(name[0])*0x94d049bb133111eb ^ uint64(name[n-1])*0x517cc1b727220a95 ^ uint64(name[n>>1])*0x2545f4914f6cdd1d
	}
	return uint32(h ^ (h >> 32))
}

func (lg *httpLargeGroups) find(w *httpParamViews, i int) uint32 {
	x, m := &lg.refs[i], &w.fields[i]
	b := &lg.buckets[largeGroupHash(m, x.name)&lg.mask]
	if b.gen != lg.gen {
		return 0
	}
	for pos := b.head; pos != 0; {
		j := pos - 1
		y, n := &lg.refs[j], &w.fields[j]
		if m.scope == n.scope && m.parent == n.parent && x.loc == y.loc && x.name == y.name {
			return pos
		}
		pos = lg.entries[j].next
	}
	return 0
}

func (lg *httpLargeGroups) observe(w *httpParamViews, i int, t *httpFieldTotals) {
	if i >= len(lg.entries) {
		newLen := max(256, i+1, len(lg.entries)*2)
		nextEntries := make([]largeGroupEntry, newLen)
		copy(nextEntries, lg.entries)
		lg.entries = nextEntries
		nextGF := make([]uint32, newLen)
		copy(nextGF, lg.groupFor)
		lg.groupFor = nextGF
	}
	if t.groups*2 >= len(lg.buckets) {
		lg.grow(w, i)
	}
	x, m := &lg.refs[i], &w.fields[i]
	b := &lg.buckets[largeGroupHash(m, x.name)&lg.mask]
	var head uint32
	if b.gen == lg.gen {
		head = b.head
	} else {
		b.gen = lg.gen
		b.head = 0
	}
	for pos := head; pos != 0; {
		j := pos - 1
		y, n := &lg.refs[j], &w.fields[j]
		if m.scope == n.scope && m.parent == n.parent && x.loc == y.loc && x.name == y.name {
			g := &lg.entries[j].stats
			g.repeated = true
			g.conflict = g.conflict || g.shape != m.shape
			g.shape = m.shape
			t.typeConflict = t.typeConflict || g.conflict
			lg.groupFor[i] = pos
			return
		}
		pos = lg.entries[j].next
	}
	slot := uint32(i + 1)
	t.groups++
	lg.entries[i] = largeGroupEntry{next: head, stats: httpGroupStats{shape: m.shape}}
	b.head = slot
	lg.groupFor[i] = slot
}

func (v *httpParamViews) appendFast(rawWidth int, container uint8, isIdent, truncated bool, parent uint64) *httpFieldMeta {
	comp := httpValueOnly
	if isIdent {
		comp = httpNameOnly
	}
	idx := len(v.fields)
	if idx < cap(v.fields) {
		v.fields = v.fields[:idx+1]
		m := &v.fields[idx]
		m.rawWidth = rawWidth
		m.parent = parent
		m.scope = 0
		m.depth = 0
		m.container = container
		m.component = comp
		m.identifier = isIdent
		m.truncated = truncated
		if m.coldDirty {
			m.coldDirty = false
			m.overflow = false
			m.broken = false
			m.conflict = false
			m.noTrack = false
			m.unfolded = false
			m.benignSerialized = false
			m.benignUnsignedJWT = false
			m.invalidEscapes = 0
			m.layers = 0
			m.residual = false
			m.unstable = false
			m.agreement = 0
			m.reqHeaderID = 0
			m.keyFacts = httpKeyFacts{}
			m.nameBinding = 0
			m.nameUses = 0
			m.island = fieldIsland{}
		}
		return m
	}
	v.fields = append(v.fields, httpFieldMeta{
		rawWidth:   rawWidth,
		parent:     parent,
		container:  container,
		component:  comp,
		identifier: isIdent,
		truncated:  truncated,
	})
	return &v.fields[idx]
}

// Small requests use field indices in place of a general-purpose map.
// Links are one-based. A bucket only narrows the search, and equality
// uses the same four components as httpGroup. The cap bounds a collision
// chain even when every name has the same spelling at its ends.
const httpShortGroupLimit = 128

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
	if n := len(name); n > 0 {
		h += int(name[0])*31 + int(name[n>>1])*17 + int(name[n-1])
	}
	return uint8(h & (httpShortGroupLimit - 1))
}

func (s *httpShortGroups) entry(w *httpParamViews, i int) uint8 {
	x, m := &s.refs[i], &w.fields[i]
	return s.entryBucket(w, m, x.loc, x.name, shortGroupBucket(m, x.name))
}

func (s *httpShortGroups) entryBucket(w *httpParamViews, m *httpFieldMeta, loc ParamLocation, name string, h uint8) uint8 {
	refs, fields := s.refs, w.fields
	for pos := s.first[h]; pos != 0; {
		j := pos - 1
		y, n := &refs[j], &fields[j]
		if m.scope == n.scope && m.parent == n.parent && loc == y.loc && name == y.name {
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
		f.coldDirty = true
	}
	if !v.Active {
		return
	}
	f.coldDirty = true
	f.layers = uint8(min(4, max(1, v.Depth)))
	f.residual = v.Residual
	a, b := v.Raw, v.Decoded
	f.unstable = charType(a.Width, a.Digits, a.Letters, a.Slashes, a.Spaces) != charType(b.Width, b.Digits, b.Letters, b.Slashes, b.Spaces)
	if v.Union > 0 {
		f.agreement = float32(v.Shared) / float32(v.Union)
	}
}

func (f *httpFieldMeta) captureLive(st *ragel.StreamStats, act ragel.ActionFacts) {
	if st == nil {
		return
	}
	if p := int(st.Freq['%']); p > 0 {
		f.invalidEscapes = 1 - clamp01(float64(st.URLEncBytes/3)/float64(p))
		f.coldDirty = true
	}
	if !st.HasDecoded {
		return
	}
	f.coldDirty = true
	f.layers = uint8(min(4, max(1, st.NestedLayers)))
	f.residual = st.NormByteMask['%'>>6]&(uint64(1)<<('%'&63)) != 0
	f.unstable = charType(st.BytesTotal, st.Digits, st.Alphas, st.Slashes, st.Spaces) !=
		charType(st.NormLen, st.NormDigits, st.NormAlphas, st.NormSlashes, st.NormSpaces)
	if common, lost, gained, ok := act.CategoryDelta(ragel.TrackRaw, ragel.TrackDecoded); ok {
		if union := common + lost + gained; union > 0 {
			f.agreement = float32(common) / float32(union)
		}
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
	return assignFieldRoleAt(named, locationIndex(loc), shape, fit)
}
func assignFieldRoleAt(named HTTPParamRole, loc int, shape uint8, fit float32) (HTTPParamRole, float32) {
	if named != HTTPRoleUnknown {
		return named, 1
	}
	if loc == locationIndex(LocHeader) {
		return HTTPRoleMetadata, 0.8
	}
	if loc == locationIndex(LocCookie) {
		return HTTPRoleMetadata, 0.6
	}
	if loc == locationIndex(LocPath) {
		return HTTPRoleIdentifier, 0.75
	}
	if fit < 0.65 {
		return HTTPRoleUnknown, 0
	}
	roles := [8]HTTPParamRole{0, HTTPRoleNumber, HTTPRoleIdentifier, HTTPRoleToken, HTTPRoleToken, HTTPRoleDocument, HTTPRoleURL, HTTPRoleText}
	return roles[shape], fit * 0.5
}

func roleEvidence(role HTTPParamRole, v *[88]float32, h *paramRouteEvidence) (fit, route, risk float32) {
	switch role {
	case HTTPRoleCredential, HTTPRoleToken:
		fit = max(v[DimHashLike], v[DimB64JWTLike], v[DimAlphaIdentPurity], v[DimNumericPurity])
		route = h.auth
		risk = v[Dim2xSubAuthJWTTamper]
	case HTTPRoleURL:
		fit = max(v[DimURIPathLike], v[Dim2xSuppressSafeURI])
		route = h.webhook
		risk = max(v[Dim2xSubURLAuthorityRisk], v[Dim2xSubOpenRedirect], v[DimPrimPathTraversal])
	case HTTPRoleDocument:
		fit = max(v[DimStructuredLike], v[Dim2xSuppressCleanStruct])
		route = h.webhook
		risk = max(v[DimPrimDeserMagic], v[Dim2xFormatProtoAnomaly], v[DimPrimXXEEntity])
	case HTTPRoleFile:
		fit = max(v[DimURIPathLike], v[DimAlphaIdentPurity])
		route = h.upload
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
		route = h.bulk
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
	t.observeShapeAt(w, i, locationIndex(loc), loc, name, shape, fit, risk)
}

func (t *httpFieldTotals) observeShape(w *httpParamViews, i int, loc ParamLocation, name string, shape uint8, fit, risk float32) {
	t.observeShapeAt(w, i, locationIndex(loc), loc, name, shape, fit, risk)
}

func (t *httpFieldTotals) observeZeroAt(w *httpParamViews, i int, locIdx int, loc ParamLocation, name string, v *PVec2x) {
	shape, fit := fieldShape(v)
	t.observeShapeZeroAt(w, i, locIdx, loc, name, shape, fit)
}

func (t *httpFieldTotals) observeScalarAt(w *httpParamViews, i int, locIdx int, loc ParamLocation, name string, v *PVec2x, isNumber bool) {
	var shape uint8
	var fit float32
	if isNumber {
		shape, fit = DimNumericPurity+1, 1
	} else {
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
	}
	t.observeShapeZeroAt(w, i, locIdx, loc, name, shape, fit)
}

func (t *httpFieldTotals) observeShapeZeroAt(w *httpParamViews, i int, locIdx int, loc ParamLocation, name string, shape uint8, fit float32) {
	t.counts[locIdx]++
	m := &w.fields[i]
	m.shape, m.fit = shape, fit
	m.risk = 0
	if s := w.short; s != nil {
		h := shortGroupBucket(m, name)
		slot := s.entryBucket(w, m, loc, name, h)
		if slot == 0 {
			slot = uint8(i + 1)
			t.groups++
			s.entries[i] = shortGroupEntry{s.first[h], httpGroupStats{shape: shape}}
			s.first[h] = slot
		} else {
			g := &s.entries[slot-1].stats
			g.repeated = true
			g.conflict = g.conflict || g.shape != shape
			g.shape = shape
			t.typeConflict = t.typeConflict || g.conflict
		}
		s.groupFor[i] = slot
		return
	}
	if w.useLarge {
		w.large.observe(w, i, t)
		return
	}
	t.observeGroupFallback(w, i, loc, name, m)
}

func (t *httpFieldTotals) observeShapeAt(w *httpParamViews, i int, locIdx int, loc ParamLocation, name string, shape uint8, fit, risk float32) {
	t.counts[locIdx]++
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
		h := shortGroupBucket(m, name)
		slot := s.entryBucket(w, m, loc, name, h)
		if slot == 0 {
			slot = uint8(i + 1)
			t.groups++
			s.entries[i] = shortGroupEntry{s.first[h], httpGroupStats{shape: shape}}
			s.first[h] = slot
		} else {
			g := &s.entries[slot-1].stats
			g.repeated = true
			g.conflict = g.conflict || g.shape != shape
			g.shape = shape
			t.typeConflict = t.typeConflict || g.conflict
		}
		s.groupFor[i] = slot
		return
	}
	if w.useLarge {
		w.large.observe(w, i, t)
		return
	}
	t.observeGroupFallback(w, i, loc, name, m)
}

func (t *httpFieldTotals) observeGroupFallback(w *httpParamViews, i int, loc ParamLocation, name string, m *httpFieldMeta) {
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

// Resolve the request-local name index while the collection still owns
// the keys. Only completed group statistics cross the projection boundary.
func (w *httpParamViews) groupStats(i int, f *httpParamRef) httpGroupStats {
	m := &w.fields[i]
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
	} else if w.useLarge {
		var slot uint32
		if m.identifier {
			slot = w.large.find(w, i)
		} else if i < len(w.large.groupFor) {
			slot = w.large.groupFor[i]
		}
		if slot != 0 {
			g = w.large.entries[slot-1].stats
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

	return g
}

//go:noinline
func (t *httpFieldTotals) finishPrefixSnapshot(w *httpParamViews, i int, loc int, f *httpParamRef, m *httpFieldMeta, v *[88]float32, hints paramRouteEvidence, group httpGroupStats, peers int, sampled bool, route *httpTokenSketch, count float32, out *HTTPParamVector) {
	data := paramObservation{
		index: i, loc: loc, depth: m.depth, count: count,
		peers: peers, local: t.counts[loc],
		first: t.first, second: t.second, sum: t.sum,
		parent: m.parent, key: m.keyFacts.hash,
		hints: hints,
		risk:  m.risk, agreement: m.agreement, fit: m.fit, invalidEscapes: m.invalidEscapes,
		group: group, named: m.keyFacts.role,
		layers: m.layers, shape: m.shape, container: m.container,
		truncated: m.truncated, broken: m.broken, noTrack: m.noTrack, unstable: m.unstable, residual: m.residual, conflict: m.conflict, overflow: m.overflow,
		sampled:    sampled,
		identifier: m.identifier, present: true, routeKnown: route != nil,
	}
	if route != nil {
		data.route = *route
	}
	w.observed = append(w.observed, HTTPParamFacts{prefix: *v, context: data})
	data.project(v, out)
}

func (t *httpFieldTotals) finishPrefix(w *httpParamViews, i int, f *httpParamRef, v *[88]float32, hb *[40]float32, batch *httpParamBatch, route *httpTokenSketch, count float32, out *HTTPParamVector) {
	m := &w.fields[i]
	if f.loc == LocHeader && m.reqHeaderID == 0 {
		if id := lookupStaticReqHeaderID(f.name); id != 0 {
			m.reqHeaderID = id
			m.coldDirty = true
		}
	}
	m.admitKey(f.name)
	loc := locationIndex(f.loc)
	peers := max(1, len(w.fields)-t.identifiers)
	group := w.groupStats(i, f)
	sampled := batch.budget[loc].partial || f.loc == LocCookie && batch.stats.FilteredCookies > 0 || f.loc == LocBody && batch.stats.Incomplete
	hints := paramRouteEvidence{
		auth:    hb[Dim2xHTTPIsAuthLogin-88],
		webhook: hb[Dim2xHTTPIsWebhookRPC-88],
		upload:  hb[Dim2xHTTPIsUpload-88],
		bulk:    hb[Dim2xHTTPIsBulkExport-88],
		anomaly: hb[Dim2xHTTPWAFBypassHdr-88],
	}
	if w.snapshot {
		t.finishPrefixSnapshot(w, i, loc, f, m, v, hints, group, peers, sampled, route, count, out)
		return
	}
	copy(out[:88], v[:88])
	clear(out[88:])
	out[DimHTTPParamPresent] = 1
	out[DimHTTPParamPath+loc] = 1
	role, confidence := assignFieldRoleAt(m.keyFacts.role, loc, m.shape, m.fit)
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
	out[DimHTTPParamRoleFit], out[DimHTTPParamRouteFit], out[DimHTTPParamRoleRisk] = roleEvidence(role, v, &hints)
	out[DimHTTPParamIncomplete] = httpBit(m.truncated || m.overflow || m.noTrack || m.broken || sampled)
	risk := m.risk
	out[DimHTTPParamRisk] = risk
	if risk > 0 || m.identifier {
		out[DimHTTPParamFamilyCount] = fieldFamilies(v)
	}
	out[DimHTTPParamBoundaryIssue] = max(httpBit(m.broken), v[DimQuoteImbalance], v[Dim2xSubCRLFHeaderSplit])
	out[DimHTTPParamContainerConflict] = httpBit(m.conflict)
	out[DimHTTPParamBenignStructure] = max(v[Dim2xSuppressCleanStruct], v[Dim2xSuppressSafeURI], v[Dim2xSuppressProse], v[Dim2xSuppressArticleHTML])
	out[DimHTTPParamProtocolAnomaly] = hints.anomaly
	if route != nil {
		sketch := *route
		sketch.recordHash(m.keyFacts.hash)
		if m.parent != 0 {
			sketch.recordHash(m.parent)
		}
		if uint(loc) < uint(len(paramSketchLocLUT)) {
			c := paramSketchLocLUT[loc]
			sketch.acc[c.idx] += c.sign
		} else {
			sketch.recordHash(0x100 + uint64(loc))
		}
		if uint(role) < uint(len(paramSketchRoleLUT)) {
			c := paramSketchRoleLUT[role]
			sketch.acc[c.idx] += c.sign
		} else {
			sketch.recordHash(0x200 + uint64(role))
		}
		framing := modelFraming(m.container)
		if uint(framing) < uint(len(paramSketchFramingLUT)) {
			c := paramSketchFramingLUT[framing]
			sketch.acc[c.idx] += c.sign
		} else {
			sketch.recordHash(0x300 + uint64(framing))
		}
		sketch.finish(out[DimHTTPParamSketchStart:])
	}
	out[DimHTTPParamCount] = count
	out[DimHTTPParamLocationShare] = float32(t.counts[loc]) / float32(peers)
	out[DimHTTPParamRepeated] = httpBit(group.repeated)
	out[DimHTTPParamRepeatedTypeConflict] = httpBit(group.conflict)
	if peers > 1 {
		out[DimHTTPParamRelativeRisk] = clamp01(float64(risk) - (t.sum-float64(risk))/float64(peers-1))
		out[DimHTTPParamPeerRisk] = t.first
		if risk == t.first {
			out[DimHTTPParamPeerRisk] = t.second
		}
	}
}

func httpFieldCount(n int) float32 {
	return clamp01(math.Log1p(float64(n)) / math.Log1p(256))
}

func (w *httpParamViews) sourceVector(_ *httpParamBatch, _ int, p *ParamSlot) *PVec2x {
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
