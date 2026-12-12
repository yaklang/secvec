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
	fields, minSamples int
}

type httpRouteProfile struct {
	samples int
	fields  map[httpProfileKey]*httpProfileRange
}

type httpProfileKey struct {
	name      string
	parent    uint64
	container uint8
	body      bool
}
type httpProfileRange struct {
	samples, min, max, last int
	kinds                   uint8
	symbols                 [2]uint64
}

type httpProfileSample struct {
	key     httpProfileKey
	length  int
	kind    uint8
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
}

// NewHTTPProfileBuilder constructs a bounded offline trainer. Choose limits
// and minimum support before training. Unseen routes are always review-only.
func NewHTTPProfileBuilder(maxRoutes, maxFields, minSamples int) (*HTTPProfileBuilder, error) {
	if maxRoutes <= 0 || maxFields <= 0 || minSamples <= 0 {
		return nil, errors.New("secvec: positive HTTP profile limits and support required")
	}
	return &HTTPProfileBuilder{profile: &HTTPProfile{routes: make(map[string]*httpRouteProfile), minSamples: minSamples}, maxRoutes: maxRoutes, maxFields: maxFields}, nil
}

// ObserveTrusted commits a complete request atomically. The same extraction
// settings should be used for training and serving. K does not limit the
// observations. Incomplete training examples are rejected before updating.
func (b *HTTPProfileBuilder) ObserveTrusted(raw []byte, cfg HTTPMultiConfig, w *HTTPRegionWorkspace) error {
	if b == nil || b.profile == nil || w == nil {
		return errors.New("secvec: active HTTP profile builder and workspace required")
	}
	w.context.active = true
	w.context.builder = b
	defer func() {
		w.context.reset()
		b.endpoint = ""
		clear(b.samples)
		b.samples = b.samples[:0]
	}()
	report, err := EmbedHTTPMultiInto(raw, cfg, w)
	if err != nil {
		return err
	}
	if report.Regions.Stats.Incomplete || len(b.endpoint) > 512 || len(b.endpoint) == 0 || b.endpoint[0] == ' ' {
		return errors.New("secvec: incomplete HTTP profile example or invalid endpoint")
	}
	p := b.profile
	r := p.routes[b.endpoint]
	if r == nil {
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
	if r.samples == 0 {
		p.routes[strings.Clone(b.endpoint)] = r
	}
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

func (c *httpContextState) shape(f httpParamRef, meta *httpFieldMeta, v *PVec2x, st *ragel.StreamStats) {
	var expected *httpProfileRange
	key := httpProfileKey{f.name, meta.parent, meta.container, f.loc == LocBody}
	if c.builder == nil {
		if c.route.samples < c.profile.minSamples {
			return
		}
		expected = c.route.fields[key]
		if expected == nil {
			c.flags |= HTTPUnknownField
			return
		}
		if expected.samples < c.profile.minSamples {
			return
		}
	}
	x := httpProfileSample{key: key, length: len(f.value)}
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
		c.builder.samples = append(c.builder.samples, x)
		return
	}
	if expected.kinds&x.kind == 0 {
		c.flags |= HTTPUnexpectedType
	}
	// Leave headroom for natural variation in lengths.
	if x.length < expected.min-expected.min/4 || x.length > expected.max+expected.max/4 {
		c.flags |= HTTPUnexpectedLength
	}
	if x.symbols[0]&^expected.symbols[0] != 0 || x.symbols[1]&^expected.symbols[1] != 0 {
		c.flags |= HTTPUnexpectedSymbols
	}
}
