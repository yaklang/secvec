//go:build minirehs_regions

package secvec

import (
	"errors"
	"strings"

	"github.com/yaklang/minirehs/ragel"
)

// HTTPProfile is an immutable baseline for a single virtual service.
// It stores normalized method + route, field names and coarse distributions.
// It never retains headers, cookies, request buffers or field values.
type HTTPProfile struct {
	routes             map[string]*httpRouteProfile
	skeletons          map[string]*httpRouteProfile
	published          map[HTTPPublishedRead]struct{}
	businessAliases    map[businessAliasKey]httpKeyFacts
	businessVocabulary [32]byte
	bizKeyAliases      map[string]string
	fields, minSamples int
	closed             bool
	separatePolicy     bool
	domainIntel        bool
}

type httpRouteProfile struct {
	samples              int
	minFields, maxFields int
	fields               map[httpProfileKey]*httpProfileRange
}

type httpProfileKey struct {
	name      string
	location  ParamLocation
	parent    uint64
	container uint8
	body      bool
}
type httpProfileRange struct {
	samples, min, max, last int
	kinds                   uint8
	domains                 HTTPParamDomain
	symbols                 [2]uint64
}

type httpProfileSample struct {
	key     httpProfileKey
	length  int
	kind    uint8
	domain  HTTPParamDomain
	symbols [2]uint64
}

// HTTPProfileBuilder learns only from explicitly supplied trusted examples.
// A builder has one owner. MaxRoutes and MaxFields bound the whole profile.
// MinSamples gates field and type checks on sparse routes.
type HTTPProfileBuilder struct {
	profile              *HTTPProfile
	maxRoutes, maxFields int
	endpoint             string
	samples              []httpProfileSample
	extraSamples         []httpProfileSample
}

// NewHTTPProfileBuilder constructs a bounded offline trainer. Choose limits
// and minimum support before training. The default profile only requests review.
func NewHTTPProfileBuilder(maxRoutes, maxFields, minSamples int) (*HTTPProfileBuilder, error) {
	if maxRoutes <= 0 || maxFields <= 0 || minSamples <= 0 {
		return nil, errors.New("secvec: positive HTTP profile limits and support required")
	}
	return &HTTPProfileBuilder{profile: &HTTPProfile{routes: make(map[string]*httpRouteProfile), minSamples: minSamples}, maxRoutes: maxRoutes, maxFields: maxFields}, nil
}

// ObserveTrusted commits a complete request atomically. The same extraction
// settings should be used for training and serving. K does not limit the
// observations. Incomplete training examples are rejected before updating.
// When a workspace byte reservation is configured, use the same screening
// limits and transport semantics as DetectInto. Otherwise preserve legacy
// profile extraction.
func (b *HTTPProfileBuilder) ObserveTrusted(raw []byte, cfg HTTPMultiConfig, w *HTTPRegionWorkspace) error {
	if b == nil || b.profile == nil || w == nil {
		return errors.New("secvec: active HTTP profile builder and workspace required")
	}
	if w.byteBudget.StandardBytes > 0 {
		if err := w.context.enableScreen(cfg); err != nil {
			return err
		}
	}
	w.context.active = true
	w.context.builder = b
	defer func() {
		w.context.reset()
		b.endpoint = ""
		clear(b.samples)
		b.samples = b.samples[:0]
		clear(b.extraSamples)
		b.extraSamples = b.extraSamples[:0]
	}()
	report, err := EmbedHTTPMultiInto(raw, cfg, w)
	if err != nil {
		return err
	}
	if report.Regions.Stats.Incomplete || len(b.endpoint) > 512 || len(b.endpoint) == 0 || b.endpoint[0] == ' ' {
		return errors.New("secvec: incomplete HTTP profile example or invalid endpoint")
	}
	p := b.profile
	sk := canonicalRouteSkeleton(b.endpoint)
	r := p.routes[b.endpoint]
	if r == nil && p.skeletons != nil && sk != b.endpoint {
		r = p.skeletons[sk]
	}
	isNewRoute := r == nil
	if isNewRoute {
		if len(p.routes) >= b.maxRoutes {
			return errors.New("secvec: HTTP profile route limit")
		}
		r = &httpRouteProfile{fields: make(map[httpProfileKey]*httpProfileRange)}
	}
	var fresh map[httpProfileKey]bool
	for i := range b.samples {
		k := b.samples[i].key
		if len(k.name) > 128 {
			return errors.New("secvec: HTTP profile field name too long")
		}
		if r.fields[k] == nil {
			if fresh == nil {
				fresh = make(map[httpProfileKey]bool)
			}
			fresh[k] = true
			if len(fresh) > b.maxFields-p.fields {
				return errors.New("secvec: HTTP profile field limit")
			}
		}
	}
	if isNewRoute {
		epClone := strings.Clone(b.endpoint)
		p.routes[epClone] = r
		if p.skeletons == nil {
			p.skeletons = make(map[string]*httpRouteProfile)
		}
		if p.skeletons[sk] == nil {
			p.skeletons[strings.Clone(sk)] = r
		}
		r.minFields = len(b.samples)
	}
	r.minFields = min(r.minFields, len(b.samples))
	r.maxFields = max(r.maxFields, len(b.samples))
	r.samples++
	for i := range b.samples {
		x := &b.samples[i]
		f := r.fields[x.key]
		if f == nil {
			f = &httpProfileRange{min: x.length}
			k := x.key
			k.name = strings.Clone(k.name)
			r.fields[k] = f
			p.fields++
		}
		if f.last != r.samples {
			f.samples++
			f.last = r.samples
		}
		f.min = min(f.min, x.length)
		f.max = max(f.max, x.length)
		f.kinds |= x.kind
		f.domains |= x.domain
		f.symbols[0] |= x.symbols[0]
		f.symbols[1] |= x.symbols[1]
	}
	for i := range b.extraSamples {
		x := &b.extraSamples[i]
		if len(x.key.name) > 128 {
			continue
		}
		f := r.fields[x.key]
		if f == nil {
			f = &httpProfileRange{min: x.length}
			k := x.key
			k.name = strings.Clone(k.name)
			r.fields[k] = f
		}
		if f.last != r.samples {
			f.samples++
			f.last = r.samples
		}
		f.min = min(f.min, x.length)
		f.max = max(f.max, x.length)
		f.kinds |= x.kind
		f.domains |= x.domain
		f.symbols[0] |= x.symbols[0]
		f.symbols[1] |= x.symbols[1]
	}
	return nil
}

// Freeze transfers ownership to a read-only profile and closes the builder.
func (b *HTTPProfileBuilder) Freeze() (*HTTPProfile, error) {
	if b == nil || b.profile == nil || len(b.profile.routes) == 0 {
		return nil, errors.New("secvec: no active, populated HTTP profile")
	}
	p := b.profile
	*b = HTTPProfileBuilder{}
	return p, nil
}

// ClosedService returns a copy for ScreenInto with schema enforcement
// enabled. Use this only for a single service with an exhaustive, stable
// contract. Unknown routes and fields, and deviations on well-supported
// fields become policy alerts. This does not establish malicious intent.
// InspectInto and FilterInto always keep the advisory behaviour.
func (p *HTTPProfile) ClosedService() (*HTTPProfile, error) {
	if p == nil || len(p.routes) == 0 {
		return nil, errors.New("secvec: populated HTTP profile required")
	}
	for _, route := range p.routes {
		if route.samples < p.minSamples {
			return nil, errors.New("secvec: insufficient route support for enforcement")
		}
	}
	frozen := *p
	frozen.closed = true
	frozen.separatePolicy = false
	return &frozen, nil
}

// AuditClosedService applies the same contract checks as ClosedService,
// without letting policy short-circuit attack detection. In ScreenInto and
// DetectInto, Alert, Review and Signals then describe the independent
// attack decision. PolicyViolation reports contract violations separately
// on complete requests. Callers that also enforce the contract must check
// both outputs. The original profile remains unchanged.
func (p *HTTPProfile) AuditClosedService() (*HTTPProfile, error) {
	frozen, err := p.ClosedService()
	if err != nil {
		return nil, err
	}
	frozen.separatePolicy = true
	return frozen, nil
}

const httpProfileFlags = HTTPUnknownRoute | HTTPUnknownField | HTTPUnexpectedType |
	HTTPUnexpectedLength | HTTPUnexpectedSymbols | HTTPUnexpectedFieldCount

func (c *httpContextState) policy() HTTPContextFlags {
	if !c.screen || c.profile == nil || !c.profile.closed {
		return 0
	}
	if r := c.route; r != nil && (c.fields < r.minFields || c.fields > r.maxFields) {
		c.flags |= HTTPUnexpectedFieldCount
	}
	return c.flags & httpProfileFlags
}

// Retain only punctuation and control bytes, never the actual text alphabet.
var profileSymbols = func() (a [2]uint64) {
	for i := 0; i < 128; i++ {
		if i >= 'a' && i <= 'z' || i >= 'A' && i <= 'Z' || i >= '0' && i <= '9' {
			continue
		}
		a[i/64] |= 1 << (i % 64)
	}
	return
}()

func (c *httpContextState) shape(index int, f httpParamRef, meta *httpFieldMeta, v *PVec2x, st *ragel.StreamStats) {
	legacyScoped := f.loc == LocQuery || f.loc == LocBody && (meta.container == httpForm || meta.container == httpJSON)
	domainActive := c.profile != nil && c.profile.domainIntel
	if !legacyScoped && c.builder == nil && !domainActive {
		return
	}
	if legacyScoped {
		c.fields++
	}
	locKey := ParamLocation("")
	if !legacyScoped {
		locKey = f.loc
	}
	var expected *httpProfileRange
	key := httpProfileKey{name: f.name, location: locKey, parent: meta.parent, container: meta.container, body: f.loc == LocBody}
	if c.builder == nil {
		if c.route.samples < c.profile.minSamples {
			return
		}
		expected = c.route.fields[key]
		if expected == nil {
			if legacyScoped {
				c.flags |= HTTPUnknownField
			}
			return
		}
		if expected.samples < c.profile.minSamples {
			return
		}
	}
	obsDomain := classifyBusinessParamDomain(f.value, v, st)
	x := httpProfileSample{key: key, length: len(f.value), domain: obsDomain}
	const (
		empty = 1 << iota
		numeric
		alpha
		mixed
		text
	)
	if st != nil {
		n, d, a, mask := st.BytesTotal, st.Digits, st.Alphas, st.RawByteMask
		if st.HasDecoded {
			n, d, a, mask = st.NormLen, st.NormDigits, st.NormAlphas, st.NormByteMask
		}
		x.length = n
		x.symbols = [2]uint64{mask[0] & profileSymbols[0], mask[1] & profileSymbols[1]}
		switch {
		case n == 0:
			x.kind = empty
		case n == d:
			x.kind = numeric
		case n == a:
			x.kind = alpha
		case n == a+d:
			x.kind = mixed
		default:
			x.kind = text
		}
	} else {
		// Fast scalars already established the shape without a Ragel lane.
		switch {
		case x.length == 0:
			x.kind = empty
		case v[DimNumericPurity] == 1:
			x.kind = numeric
		case v[DimAlphaIdentPurity] == 1:
			x.kind = alpha
		case v[DimSymbolDensity] > 0:
			x.kind = text
		default:
			x.kind = mixed
		}
	}
	if c.builder != nil {
		// Preserve legacy r.minFields / r.maxFields & p.fields budget counts on legacyScoped fields;
		// also record path/cookie/multipart domain observations when within remaining field capacity.
		if legacyScoped || len(c.builder.samples) < c.builder.maxFields-c.builder.profile.fields {
			if !legacyScoped {
				// Do not perturb legacy r.minFields / r.maxFields with dynamic path/cookie counts
				c.builder.extraSamples = append(c.builder.extraSamples, x)
			} else {
				c.builder.samples = append(c.builder.samples, x)
			}
		}
		return
	}
	if domainActive && c.screen && index >= 0 && c.evidence.Kind == 0 &&
		isStrictScalarDomainAttackViolation(expected.domains, obsDomain, []byte(f.value)) {
		c.evidence = HTTPBehaviorEvidence{
			Kind:     HTTPBehaviorDomainViolation,
			Track:    ragel.TrackRaw,
			Index:    index,
			Location: f.loc,
		}
	}
	if !legacyScoped {
		return
	}
	if expected.kinds&x.kind == 0 {
		c.flags |= HTTPUnexpectedType
	}
	// Leave headroom for natural variation in lengths.
	fixed := c.screen && c.profile.closed && expected.min == expected.max
	if x.length < expected.min-expected.min/4 || x.length > expected.max+expected.max/4 || fixed && x.length != expected.min {
		c.flags |= HTTPUnexpectedLength
	}
	if x.symbols[0]&^expected.symbols[0] != 0 || x.symbols[1]&^expected.symbols[1] != 0 {
		c.flags |= HTTPUnexpectedSymbols
	}
}

// HTTPProfileStats reports aggregate coverage and enforcement modes.
// It contains no field names, route keys, or input bytes.
type HTTPProfileStats struct {
	Routes, Fields         int
	Closed, SeparatePolicy bool
}

// Stats returns the current published profile counts and policy flags.
func (p *HTTPProfile) Stats() HTTPProfileStats {
	if p == nil {
		return HTTPProfileStats{}
	}
	return HTTPProfileStats{Routes: len(p.routes), Fields: p.fields, Closed: p.closed, SeparatePolicy: p.separatePolicy}
}

// Stats reports committed observations without publishing a profile.
// Like ObserveTrusted, it must be called by the owner of the builder.
func (b *HTTPProfileBuilder) Stats() HTTPProfileStats {
	if b == nil {
		return HTTPProfileStats{}
	}
	return b.profile.Stats()
}
