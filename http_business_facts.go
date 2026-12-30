//go:build minirehs_regions

package secvec

import "math/bits"

// businessMeasures is independent of SVBC layout and model version.
// Count discrete observations, but add upstream float32 measurements in
// field order so that projection reproduces the trained rounding.
type businessMeasures struct {
	methods, containers        uint8
	keys, single               uint16
	joined                     uint32
	data                       uint32
	roles                      [10]uint32
	shapes                     [8]uint32
	layers, unstable, residual uint32
	depth                      uint8
	peak, sum                  [4]float32
	location                   [5]float32
	context                    [2]float32
}

func (m *businessMeasures) add(role HTTPParamRole, a *httpFieldMeta, v *PVec2x) {
	m.data++
	m.roles[role]++
	m.shapes[a.shape]++
	if a.layers > 0 {
		m.layers++
	}
	if a.unstable {
		m.unstable++
	}
	if a.residual {
		m.residual++
	}
	m.depth = max(m.depth, uint8(min(a.depth, 8)))
	for i, dim := range [...]int{DimNaturalTextLike, DimStructuredLike, DimB64JWTLike, DimSymbolDensity} {
		m.peak[i] = max(m.peak[i], v[dim])
		m.sum[i] += v[dim]
	}
}

func setBusinessBits(dst []float32, mask uint32) {
	for mask != 0 {
		dst[bits.TrailingZeros32(mask)] = 1
		mask &= mask - 1
	}
}

// Both views use these unnormalized binary coordinates. In particular
// the content view cannot learn whether a field arrived inside a form.
func (o *HTTPBusinessObservation) relationsInto(dst *businessVector) {
	o.values.project(dst)
	setBusinessBits(dst[bizJoined:], o.measures.joined)
}

func (o *HTTPBusinessObservation) projectFields(v *businessVector) {
	*v = businessVector{}
	m := &o.measures
	setBusinessBits(v[:bizContainer], uint32(m.methods))
	setBusinessBits(v[bizContainer:bizLocation], uint32(m.containers))
	copy(v[bizLocation:bizRole], m.location[:])
	v[bizContext+3] = float32(m.depth) / 8
	copy(v[bizContext+4:bizRelation], m.context[:])
	if m.data != 0 {
		inv := 1 / float32(m.data)
		for i, n := range m.roles {
			v[bizRole+i] = float32(n) * inv
		}
		for i, n := range m.shapes {
			v[bizShape+i] = float32(n) * inv
		}
		v[bizContext] = float32(m.layers) * inv
		v[bizContext+1] = float32(m.unstable) * inv
		v[bizContext+2] = float32(m.residual) * inv
		for i, x := range m.sum {
			v[bizMorph+i] = m.peak[i]
			v[bizMorph+4+i] = x * inv
		}
	}
	setBusinessBits(v[bizRelation:bizKey], uint32(o.signals))
	setBusinessBits(v[bizKey:bizMorph], uint32(m.keys))
	setBusinessBits(v[bizUnpaired:bizTyped], uint32(m.single))
	o.relationsInto(v)
	scaleBusiness(v[:bizRole], .5)
	scaleBusiness(v[bizRole:bizRelation], 1)
	scaleBusiness(v[bizKey:bizMorph], 1)
	scaleBusiness(v[bizMorph:bizUnpaired], .5)
	scaleBusiness(v[bizUnpaired:bizTyped], .25)
	scaleBusiness(v[bizTyped:bizJoined], 1)
	scaleBusiness(v[bizJoined:], 2)
	// A structured document has two possible model normalizations.
	// Keep its relation flags unscaled until the caller selects a view.
	if o.signals&HTTPBusinessDocument == 0 {
		scaleBusiness(v[bizRelation:bizKey], 2)
		scaleBusiness(v[:], 1)
	}
}
