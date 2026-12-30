//go:build minirehs_regions

package secvec

import (
	"crypto/sha256"
	"errors"
	"math"
	"math/bits"
	"slices"
	"strings"

	"github.com/yaklang/minirehs/ragel"
)

// HTTPBusinessAlias gives a service-specific field the same business
// role as a recognized key. Location and Name must match exactly.
// For example, map a JSON line item's "copies" to "quantity" at LocBody.
type HTTPBusinessAlias struct {
	Location ParamLocation
	Name, As string
}

// WithBusinessAliases returns an immutable profile copy, replacing its
// optional business vocabulary. Only the business observer consults it.
// Supply up to 256 entries from a trusted service schema. Built-in business
// keys cannot be overridden. An empty list removes the vocabulary.
func (p *HTTPProfile) WithBusinessAliases(aliases ...HTTPBusinessAlias) (*HTTPProfile, error) {
	var profile HTTPProfile
	if p != nil {
		profile = *p
	}
	profile.businessAliases = nil
	profile.businessVocabulary = [32]byte{}
	if len(aliases) == 0 {
		return &profile, nil
	}
	if len(aliases) > 256 {
		return nil, errors.New("secvec: too many business aliases")
	}
	profile.businessAliases = make(map[businessAliasKey]string, len(aliases))
	for _, a := range aliases {
		if (a.Location != LocBody && a.Location != LocQuery && a.Location != LocCookie) || !validBusinessLabel(a.Name) ||
			businessKey(a.Name) >= 0 || businessKey(a.As) < 0 {
			return nil, errors.New("secvec: invalid business alias")
		}
		key := businessAliasKey{a.Location, strings.Clone(a.Name)}
		if profile.businessAliases[key] != "" {
			return nil, errors.New("secvec: duplicate business alias")
		}
		profile.businessAliases[key] = strings.Clone(a.As)
	}
	// Compute once, off the request path. Sort a copy to make the
	// fingerprint independent of configuration order. Validated names
	// and locations are at most 128 bytes, so a byte delimits each part.
	ordered := slices.Clone(aliases)
	slices.SortFunc(ordered, func(a, b HTTPBusinessAlias) int {
		if a.Location != b.Location {
			return strings.Compare(string(a.Location), string(b.Location))
		}
		return strings.Compare(a.Name, b.Name)
	})
	buf := []byte("secvec-business-aliases-v1")
	for _, a := range ordered {
		for _, field := range [...]string{string(a.Location), a.Name, a.As} {
			buf = append(buf, byte(len(field)))
			buf = append(buf, field...)
		}
	}
	profile.businessVocabulary = sha256.Sum256(buf)
	return &profile, nil
}

// An absent profile and a profile with no aliases are equivalent.
func (p *HTTPProfile) vocabulary() [32]byte {
	if p == nil {
		return [32]byte{}
	}
	return p.businessVocabulary
}

func (p *HTTPProfile) businessName(f httpParamRef) string {
	if p != nil && len(p.businessAliases) != 0 && len(f.name) <= maxBusinessLabelBytes {
		if alias := p.businessAliases[businessAliasKey{f.loc, f.name}]; alias != "" {
			return alias
		}
	}
	return f.name
}

// HTTPBusinessSignals describes structural evidence for workload
// classification. A bit describes an observation, never permission to
// perform an operation. Several bits may occur together.
type HTTPBusinessSignals uint32

const (
	HTTPBusinessLogin          HTTPBusinessSignals = 1 << iota // identity and credential
	HTTPBusinessGrant                                          // client and grant
	HTTPBusinessSearch                                         // text and a page or filter
	HTTPBusinessMessage                                        // role and content
	HTTPBusinessEvent                                          // event and time
	HTTPBusinessMetric                                         // metric and value
	HTTPBusinessOrder                                          // product and quantity
	HTTPBusinessOperation                                      // query and operation name keys
	HTTPBusinessSQLRead                                        // linked projection and source
	HTTPBusinessSQLCompute                                     // computation bound to a source
	HTTPBusinessMarkup                                         // markup with a completed element
	HTTPBusinessEmbeddedCode                                   // markup with a script or handler
	HTTPBusinessFilterKey                                      // operator-shaped JSON key
	HTTPBusinessUpload                                         // multipart filename or content
	HTTPBusinessRPC                                            // framed RPC field
	HTTPBusinessDocument                                       // structured field in a document role
	HTTPBusinessNamedOperation                                 // exact declaration and operation name in the same scope
)

// HTTPBusinessGap records missing or unreliable context. Several causes
// can apply to one request, even when security detection is complete.
type HTTPBusinessGap uint16

const (
	HTTPBusinessUnverified        HTTPBusinessGap = 1 << iota // no usable observation or capture not confirmed complete
	HTTPBusinessScanGap                                       // detector coverage, configuration or resource limit
	HTTPBusinessProtocolGap                                   // ambiguous wire framing or unsupported request line
	HTTPBusinessDecodeGap                                     // uncertain decoding, including repeated invalid encodings
	HTTPBusinessFieldGap                                      // truncated, malformed or untracked field
	HTTPBusinessContainerConflict                             // body conflicts with its declared media type
	HTTPBusinessScopeLimit                                    // too many distinct objects with recognized keys
	HTTPBusinessVariableLimit                                 // too many variable sets
)

// HTTPBusinessObservation is a detached, copyable request summary.
// It contains no strings, raw values, token IDs or model predictions.
// Its zero value is incomplete.
type HTTPBusinessObservation struct {
	shapes     businessShapes
	partners   uint16
	ordered    businessPairs
	unpaired   uint16
	typedParts bool
	mixedPair  bool
	signals    HTTPBusinessSignals
	values     businessValues
	fields     int
	gaps       HTTPBusinessGap
	complete   bool
	conflict   bool
	hasData    bool
	dangling   [8]uint16
	vocabulary [32]byte
	vector     businessVector
}

// Signals returns the observed relations, including those outside Top-K.
func (o *HTTPBusinessObservation) Signals() HTTPBusinessSignals { return o.signals }

// Cooccurs reports that two distinct key-pair signals were observed in
// the same scope. Unrelated records may set both Signals without an edge.
// Each argument must select one of HTTPBusinessLogin..HTTPBusinessOperation.
// On incomplete observations a missing edge is not proof of absence.
func (o *HTTPBusinessObservation) Cooccurs(a, b HTTPBusinessSignals) bool {
	if o == nil || a == b || a > HTTPBusinessOperation || b > HTTPBusinessOperation ||
		bits.OnesCount32(uint32(a)) != 1 || bits.OnesCount32(uint32(b)) != 1 {
		return false
	}
	i, j := bits.TrailingZeros32(uint32(a)), bits.TrailingZeros32(uint32(b))
	return o.vector[bizJoined+businessEdge(i, j)] != 0
}

// HTTPBusinessDomains is a snapshot of value types on paired keys.
// In each mask, bits 2*i and 2*i+1 are the two key roles of signal
// 1<<i (0 <= i < 8). Both bits require a partner in their own scope.
// No names, values, counts or identifiers are retained.
type HTTPBusinessDomains struct {
	Scalar, Quantity, Boolean uint16
}

// PairedDomains returns the captured key-role masks without applying
// model-specific projections. Consult Complete for coverage.
func (o *HTTPBusinessObservation) PairedDomains() HTTPBusinessDomains {
	if o == nil {
		return HTTPBusinessDomains{}
	}
	return HTTPBusinessDomains{
		Scalar:   o.values[businessScalarValue],
		Quantity: o.values[businessQuantity],
		Boolean:  o.values[businessBoolean],
	}
}

// Fields counts all admitted value regions, including fast scalars.
func (o *HTTPBusinessObservation) Fields() int { return o.fields }

// Complete reports whether the capture and the bounded relation
// collector were sufficient for classification.
func (o *HTTPBusinessObservation) Complete() bool { return o.complete }

// Gaps returns zero for a complete observation. A zero-value observation
// is unverified. Check the detection error separately.
func (o *HTTPBusinessObservation) Gaps() HTTPBusinessGap {
	if !o.complete && o.gaps == 0 {
		return HTTPBusinessUnverified
	}
	return o.gaps
}

// Conflict reports contradictory or duplicate operation bindings.
// It affects only business classification, never the security verdict.
func (o *HTTPBusinessObservation) Conflict() bool { return o.conflict }

// DetectBusinessInto runs DetectInto with an additional read-only
// observer on the same pass. Use ShadowBusinessInto for partial captures.
func (d *HTTPDetector) DetectBusinessInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace) (HTTPDetection, HTTPBusinessObservation, error) {
	b := w.beginBusiness(profile)
	r, err := d.DetectInto(raw, cfg, profile, w)
	// Use the same coverage proof as the worker. An invalid encoding can
	// produce a complete security alert but cannot support a trusted label.
	var coverage HTTPShadowDecision
	if err == nil {
		coverage.Issues = r.Regions.CoverageIssues()
		coverage.coverage(&r, HTTPInputComplete)
	}
	return r, b.finish(w, err, HTTPInputComplete, coverage.Status), err
}

// ShadowBusinessInto preserves ShadowInto's verdict and advice. An
// unverified transport input cannot contribute an eligible observation.
func (d *HTTPDetector) ShadowBusinessInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace, opts HTTPShadowOptions) (HTTPDetection, HTTPShadowDecision, HTTPBusinessObservation, error) {
	b := w.beginBusiness(profile)
	r, advice, err := d.ShadowInto(raw, cfg, profile, w, opts)
	return r, advice, b.finish(w, err, opts.Input, advice.Status), err
}

// Method, carrier, location shares, role and shape distributions,
// encoding and peer context, relations, key roles, local morphology,
// unpaired key roles and scalar kinds. The final block holds
// co-occurrences of complete relations in the same object.
// No route, field spelling, class label or security score is projected.
const (
	bizContainer = 6
	bizLocation  = 11
	bizRole      = 16
	bizShape     = 26
	bizContext   = 34
	bizRelation  = 40
	bizDocument  = bizRelation + 15 // HTTPBusinessDocument
	bizKey       = bizRelation + 17
	bizMorph     = bizKey + 16
	bizUnpaired  = bizMorph + 8
	bizTyped     = bizUnpaired + 16
	bizJoined    = bizTyped + len(businessValues{})*len(typedValueKeys)
	bizSize      = bizJoined + 8*7/2
)

type businessVector [bizSize]float32

type httpBusinessCapture struct {
	HTTPBusinessObservation
	active     bool
	data, used int
	scopes     [32]businessScope
	variables  httpVariableIndex
}

type businessScope struct {
	shapes           [16]uint16
	scope            int
	document         uint32
	place, container uint8
	keys             uint16
	linked           uint16
	values           businessValues
	operation        int // one-based index in the current frame
	from, to         uint16
}

func (w *HTTPRegionWorkspace) beginBusiness(profile *HTTPProfile) *httpBusinessCapture {
	if w == nil {
		return nil
	}
	if w.business == nil {
		w.business = new(httpBusinessCapture)
	}
	*w.business = httpBusinessCapture{active: true}
	if profile != nil {
		w.business.variables.aliases = profile.businessAliases
		w.business.vocabulary = profile.businessVocabulary
	}
	return w.business
}

func (b *httpBusinessCapture) method(method string) {
	i := 5
	switch method {
	case "GET", "HEAD":
		i = 0
	case "POST":
		i = 1
	case "PUT":
		i = 2
	case "PATCH":
		i = 3
	case "DELETE":
		i = 4
	}
	b.vector[i] = 1
}

// Adjacent key roles form a relation only within one exact object,
// parameter list or form. An identical JSON path in another array
// element has a different opening offset. Never join by a hash alone.
func businessKey(name string) int {
	var key [32]byte
	if len(name) > len(key) {
		return -1
	}
	for i := 0; i < len(name); i++ {
		key[i] = asciiLowerLUT[name[i]]
	}
	switch string(key[:len(name)]) {
	case "login", "email", "user", "username", "account":
		return 0
	case "password", "passwd", "pwd", "otp":
		return 1
	case "client_id", "clientid":
		return 2
	case "grant_type", "response_type":
		return 3
	case "search", "q", "keyword", "term":
		return 4
	case "page", "limit", "page_size", "offset", "filter", "sort":
		return 5
	case "role", "speaker":
		return 6
	case "content", "message", "text":
		return 7
	case "event", "event_type", "action":
		return 8
	case "time", "timestamp", "ts", "created_at":
		return 9
	case "metric", "measurement", "series":
		return 10
	case "value", "reading":
		return 11
	case "sku", "product", "product_id", "item_id":
		return 12
	case "qty", "quantity", "units":
		return 13
	case "query":
		return 14
	case "operationname", "operation_name":
		return 15
	}
	return -1
}

func (b *httpBusinessCapture) bind(k, place int, m *httpFieldMeta) *businessScope {
	b.vector[bizKey+k] = 1
	for i := 0; i <= b.used; i++ {
		if i == len(b.scopes) {
			b.gaps |= HTTPBusinessScopeLimit
			return nil
		}
		s := &b.scopes[i]
		if i == b.used {
			*s = businessScope{scope: m.scope, document: m.document, place: uint8(place), container: m.container}
			b.used++
		} else if s.scope != m.scope || s.document != m.document || s.place != uint8(place) || s.container != m.container {
			continue
		}
		if s.keys&(1<<(k^1)) != 0 {
			b.signals |= 1 << (k / 2)
		}
		if k >= 14 && s.keys&(1<<k) != 0 {
			b.conflict = true
		}
		s.keys |= 1 << k
		return s
	}
	return nil
}

func (b *httpBusinessCapture) fieldOutput(w *HTTPRegionWorkspace, index int, v *PVec2x, st *ragel.StreamStats, acts ragel.ActionFacts) {
	f, m := w.frame.batch.slots[index], &w.views.fields[index]
	if !b.fieldCoreOutput(w, index, v, st, acts) {
		return
	}
	enc := argumentEncoding(f.loc, m)
	var obs ragel.ReductionFacts
	if enc == ragel.FieldIdentity {
		obs = acts.Reduction(ragel.TrackRaw)
	} else {
		obs = acts.FieldReduction()
		mapping := obs.Coverage()
		if !mapping.Mapped || mapping.Encoding != enc || mapping.Limited || mapping.Runs > ragel.MaxSyntaxEdits ||
			mapping.ErrorAt != -1 || mapping.From != 0 || int(mapping.To) != len(f.value) {
			return
		}
		var tmp ragel.SyntaxSummary
		if obs.Summary.Read(&tmp) == nil {
			return
		}
		if f.loc == LocCookie && (mapping.Changes == 0 || int(mapping.Changes) != int(st.Freq['%']) ||
			int(tmp.Processed)+2*int(mapping.Changes) != len(f.value)) {
			return
		}
	}
	var summary ragel.SyntaxSummary
	var registers ragel.TokenRegisters
	if obs.Summary.Read(&summary) == nil || obs.Registers.Read(&registers) == nil {
		return
	}
	b.applyArgumentSyntax(m, &summary, completedArgument(&summary, &registers))
}

func (b *httpBusinessCapture) applyArgumentSyntax(m *httpFieldMeta, s *ragel.SyntaxSummary, a *argumentState) {
	if a == nil || s.Status.Incomplete() {
		return
	}
	if m.argument == ragel.SyntaxSQL {
		q := &s.SQL
		if a.at(0) == argSelect && q.Status == ragel.SyntaxComplete && q.Recoveries == 0 && q.Statements == 1 && q.LinkedClauses > 0 && q.Bindings.Sources > 0 && q.Bindings.Mutations == 0 {
			b.signals |= HTTPBusinessSQLRead
			if q.Flow.SourcedComputations > 0 {
				b.signals |= HTTPBusinessSQLCompute
			}
		}
	} else if s.Markup.Elements > 0 && s.Markup.Recoveries == 0 && !s.Markup.Status.Incomplete() {
		b.signals |= HTTPBusinessMarkup
		if s.Markup.Scripts+s.Markup.ScriptAttrs > 0 {
			b.signals |= HTTPBusinessEmbeddedCode
		}
	}
}

func (b *httpBusinessCapture) fieldCoreOutput(w *HTTPRegionWorkspace, index int, v *PVec2x, st *ragel.StreamStats, acts ragel.ActionFacts) bool {
	f, m := w.frame.batch.slots[index], &w.views.fields[index]
	b.fields++
	if m.truncated || m.broken || m.overflow || m.noTrack || m.document == math.MaxUint32 {
		b.gaps |= HTTPBusinessFieldGap
	}
	if m.conflict {
		b.gaps |= HTTPBusinessContainerConflict
	}
	if f.loc == LocBody {
		b.vector[bizContainer+int(m.container)] = 1
		if m.envelope != httpOpaque {
			b.vector[bizContainer+int(m.envelope)] = 1
		}
		if m.container == httpMultipart && (m.filename || m.fileContent) {
			b.signals |= HTTPBusinessUpload
		}
		if m.container == httpRPC || m.envelope == httpRPC {
			b.signals |= HTTPBusinessRPC
		}
		if m.container == httpJSON && len(f.name) > 1 && f.name[0] == '$' {
			b.signals |= HTTPBusinessFilterKey
		}
	}
	if f.loc == LocPath || f.loc == LocHeader || m.component == httpNameOnly {
		return false
	}
	b.data++
	b.hasData = b.hasData || len(f.value) != 0
	name := w.context.profile.businessName(f)
	key := m.keyFacts
	if name != f.name {
		key = independentKey(name)
	}
	role, fit := assignFieldRole(key.role, f.loc, m.shape, m.fit)
	b.vector[bizRole+int(role)]++
	b.vector[bizShape+int(m.shape)]++
	b.vector[bizContext] += httpBit(m.layers > 0)
	b.vector[bizContext+1] += httpBit(m.unstable)
	b.vector[bizContext+2] += httpBit(m.residual)
	b.vector[bizContext+3] = max(b.vector[bizContext+3], float32(min(m.depth, 8))/8)
	for i, dim := range [...]int{DimNaturalTextLike, DimStructuredLike, DimB64JWTLike, DimSymbolDensity} {
		b.vector[bizMorph+i] = max(b.vector[bizMorph+i], v[dim])
		b.vector[bizMorph+4+i] += v[dim]
	}
	if role == HTTPRoleDocument && v[DimStructuredLike] > 0 {
		b.signals |= HTTPBusinessDocument
	}
	if m.component == httpValueOnly && !m.broken && !m.truncated && !m.conflict {
		// Only schema roles are stable across locations. An inferred
		// role would count transport and value shape a second time.
		if fit != 1 {
			role = HTTPRoleUnknown
		}
		shape := businessShape(f, role, m, v, st)
		k := businessKey(name)
		chat := m.inputRole != 0 && w.context.jsonBody && !w.budget.ambiguousPrompt
		// Account and product identifiers can be represented as
		// numbers or as strings by different clients. Their wire
		// representation is not a distinct business interaction.
		if (k == 0 || k == 12) && shape&(shapeNumber|shapeAlphanumeric|shapeIdentifier|shapeMailbox) != 0 {
			shape = shapeWord
		}
		if k < 0 {
			if !chat || m.inputRole != textType {
				b.shapes[contentKeys+int(role)] |= shape
			}
		} else {
			b.shapes[k] |= shape
		}
		if k >= 0 && len(f.value) > 0 && !m.filename && !m.fileContent {
			s := b.bind(k, locationIndex(f.loc), m)
			if s != nil {
				s.shapes[k] |= shape
				s.values[w.businessValueFacts(k, m, v, st, acts)] |= 1 << k
				if chat && m.businessScalar == 0 {
					switch {
					case m.inputRole == partsRole:
						s.linked |= 1 << k
					case m.inputRole == userInput, m.inputRole == assistantText:
						b.ordered[speakerPair] |= contentKinds(shape) << (4 * (m.inputRole - userInput))
						if f.name == "text" {
							s.linked |= 1 << k
							b.typedParts = true
							b.bindShapes(messagePair, shapeWord, shape)
						}
					}
				}
				if k >= 14 {
					b.operationOutput(s, w, index, k, st, acts)
				}
			}
		}
	}
	if st == nil || (m.argument != ragel.SyntaxSQL && m.argument != argumentWeb) || st.BytesTotal != len(f.value) {
		return false
	}
	return true
}

func (b *httpBusinessCapture) finish(w *HTTPRegionWorkspace, err error, input HTTPInputState, status HTTPStatus) HTTPBusinessObservation {
	if b == nil {
		return HTTPBusinessObservation{}
	}
	b.active = false
	b.variables.aliases = nil
	if err != nil {
		return HTTPBusinessObservation{}
	}
	if input != HTTPInputComplete {
		b.gaps |= HTTPBusinessUnverified
	}
	if w.budget.unsupportedLine {
		status |= HTTPStatusProtocolError | HTTPStatusIncomplete
	}
	if status&(HTTPStatusIncomplete|HTTPStatusBudgetExceeded|HTTPStatusConfigurationError|HTTPStatusModelError) != 0 {
		b.gaps |= HTTPBusinessScanGap
	}
	if status&HTTPStatusProtocolError != 0 {
		b.gaps |= HTTPBusinessProtocolGap
	}
	if status&HTTPStatusDecodeError != 0 {
		b.gaps |= HTTPBusinessDecodeGap
	}
	if b.variables.limited {
		b.gaps |= HTTPBusinessVariableLimit
	}
	b.complete = b.gaps == 0
	b.conflict = b.conflict || b.variables.duplicate
	// A late duplicate invalidates an earlier match as well. Field
	// scheduling and object member order must not affect this proof.
	if b.conflict {
		b.signals &^= HTTPBusinessNamedOperation
	}
	v := &b.vector
	copy(v[bizLocation:bizRole], w.global[104:109])
	v[bizContext+4], v[bizContext+5] = w.global[125], w.global[126]
	if b.data > 0 {
		inv := 1 / float32(b.data)
		for i := bizRole; i < bizContext+3; i++ {
			v[i] *= inv
		}
		for i := bizMorph + 4; i < bizUnpaired; i++ {
			v[i] *= inv
		}
	}
	for mask := uint32(b.signals); mask != 0; mask &= mask - 1 {
		v[bizRelation+bits.TrailingZeros32(mask)] = 1
	}
	for i := 0; i < b.used; i++ {
		b.join(&b.scopes[i])
	}
	scaleBusiness(v[:bizRole], .5)
	scaleBusiness(v[bizRole:bizRelation], 1)
	scaleBusiness(v[bizKey:bizMorph], 1)
	scaleBusiness(v[bizMorph:bizUnpaired], .5)
	scaleBusiness(v[bizUnpaired:bizTyped], .25)
	b.values.project(v)
	scaleBusiness(v[bizTyped:bizJoined], 1)
	scaleBusiness(v[bizJoined:], 2)
	// Only document observations need model-specific normalization.
	// Keep their raw relation bits so old models use the original
	// floating point operations without a second extraction.
	if b.signals&HTTPBusinessDocument == 0 {
		scaleBusiness(v[bizRelation:bizKey], 2)
		scaleBusiness(v[:], 1)
	}
	return b.HTTPBusinessObservation
}

// A document describes a field's shape. An unrelated structured setting
// should neither dilute the paired roles nor count as another binding.
// Normalize it independently with the same weight as value morphology.
func (o *HTTPBusinessObservation) project(dst *businessVector, legacy bool) *businessVector {
	if o.signals&HTTPBusinessDocument == 0 {
		return &o.vector
	}
	*dst = o.vector
	if !legacy {
		dst[bizDocument] = 0
	}
	scaleBusiness(dst[bizRelation:bizKey], 2)
	if !legacy {
		dst[bizDocument] = .5
	}
	scaleBusiness(dst[:], 1)
	return dst
}

// Upper triangle, excluding the diagonal. Each adjacent pair of key
// roles corresponds to one of the first eight business relations.
func businessEdge(i, j int) int {
	if i > j {
		i, j = j, i
	}
	return j*(j-1)/2 + i
}

func (o *HTTPBusinessObservation) join(s *businessScope) {
	keys := s.keys
	pairs := (keys & (keys >> 1)) & 0x5555
	bound := pairs | pairs<<1
	for kind, mask := range s.values {
		o.values[kind] |= mask & bound
	}
	other := keys &^ bound
	o.unpaired |= other &^ s.linked
	for mask := other; mask != 0; mask &= mask - 1 {
		o.vector[bizUnpaired+bits.TrailingZeros16(mask)] = 1
	}
	for pairs != 0 {
		i := bits.TrailingZeros16(pairs) / 2
		o.bindShapes(i, s.shapes[2*i], s.shapes[2*i+1])
		o.dangling[i] |= other
		pairs &= pairs - 1
		for mask := pairs; mask != 0; mask &= mask - 1 {
			j := bits.TrailingZeros16(mask) / 2
			o.vector[bizJoined+businessEdge(i, j)] = 1
		}
	}
}

func scaleBusiness(x []float32, weight float64) {
	var q float64
	for _, v := range x {
		q += float64(v) * float64(v)
	}
	if q != 0 {
		k := float32(weight / math.Sqrt(q))
		for i := range x {
			x[i] *= k
		}
	}
}

// HTTPBusinessVector is a detached numerical projection. It carries no
// labels, field spellings or authorization to classify a request.
type HTTPBusinessVector [bizSize]float32

// HTTPBusinessPairing describes committed relationships across carriers.
type HTTPBusinessPairing struct {
	Partners, Unpaired uint16
	Order              [speakerPair + 1]uint16
	TypedParts, Mixed  bool
}

// Pairing returns masks by value, never references into the worker.
func (o *HTTPBusinessObservation) Pairing() HTTPBusinessPairing {
	if o == nil {
		return HTTPBusinessPairing{}
	}
	return HTTPBusinessPairing{Partners: o.partners, Unpaired: o.unpaired, Order: o.ordered, TypedParts: o.typedParts, Mixed: o.mixedPair}
}

// HTTPBusinessView selects a representation of a committed observation.
type HTTPBusinessView uint8

const (
	BusinessFieldView HTTPBusinessView = iota
	BusinessRelationView
	BusinessDocumentV3View
	BusinessContentView
)

// Projection returns a copy of one requested view. Unsupported or absent
// views have no projection and do not fall through to a different version.
func (o *HTTPBusinessObservation) Projection(view HTTPBusinessView) (HTTPBusinessVector, bool) {
	if o == nil {
		return HTTPBusinessVector{}, false
	}
	var dst businessVector
	var v *businessVector
	switch view {
	case BusinessFieldView:
		v = &o.vector
	case BusinessRelationView, BusinessDocumentV3View:
		v = o.project(&dst, view == BusinessDocumentV3View)
	case BusinessContentView:
		v = o.projectContent(&dst)
	}
	if v == nil {
		return HTTPBusinessVector{}, false
	}
	return HTTPBusinessVector(*v), true
}

// HTTPBusinessDistance contains numerical diagnostics only. A vector by
// itself has no transport context or authority to assign a business label.
type HTTPBusinessDistance struct {
	Similarity, Margin float32
	Support            int
}

// Distance evaluates an unbound relation model against an already
// normalized field vector. Bound and carrier-specific models require
// an actual observation and must be evaluated with Classify.
func (m *HTTPBusinessModel) Distance(v *HTTPBusinessVector) (HTTPBusinessDistance, bool) {
	if m == nil || len(m.centers) == 0 || v == nil || m.vocabulary != nil || m.content || m.legacy {
		return HTTPBusinessDistance{}, false
	}
	var norm float64
	for _, x := range v {
		if !(x >= 0 && x <= 1) {
			return HTTPBusinessDistance{}, false
		}
		norm += float64(x) * float64(x)
	}
	if norm < 1-1e-5 || norm > 1+1e-5 {
		return HTTPBusinessDistance{}, false
	}
	d := m.Classify(&HTTPBusinessObservation{complete: true, hasData: true, vector: businessVector(*v)})
	return HTTPBusinessDistance{Similarity: d.Similarity, Margin: d.Margin, Support: d.Support}, true
}
