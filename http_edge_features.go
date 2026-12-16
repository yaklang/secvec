//go:build minirehs_regions

package secvec

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
)

// The index salt is private and independent from the persistence key.
// The hashes are internal bucket IDs, never authentication tags. Include
// lengths and separate the route, field, group and sample namespaces.
func (e *HTTPEdge) index(tag byte, first edgeID, extra uint64, tail string) edgeID {
	var buf [32 + 1 + 16 + 8 + 2 + 512]byte
	copy(buf[:], e.indexKey[:])
	buf[32] = tag
	copy(buf[33:], first[:])
	binary.LittleEndian.PutUint64(buf[49:], extra)
	binary.LittleEndian.PutUint16(buf[57:], uint16(len(tail)))
	n := copy(buf[59:], tail)
	h := sha256.Sum256(buf[:59+n])
	return edgeID(h[:16])
}

func (e *HTTPEdge) route(w *HTTPRegionWorkspace) (edgeID, bool) {
	b := w.frame.endpoint
	if len(b) < 3 || len(b) > 512 {
		return edgeID{}, false
	}
	// A different reservation is a distinct coverage policy. Preserve
	// existing route keys when the record reserve is disabled.
	policy := uint64(w.byteBudget.StandardBytes)
	if w.byteBudget.RecordReserve {
		policy |= 1 << 63
	}
	// Trusted observations cannot cross parser contracts. The empty
	// prefix preserves existing route IDs for the default contract.
	var framing edgeID
	if w.framing.WireMessage {
		framing[0] |= 1
	}
	if w.framing.UnfoldHeaders {
		framing[0] |= 2
	}
	if w.framing.JSONContainers {
		framing[0] |= 4
	}
	if w.framing.Base64JSON {
		framing[0] |= 8
	}
	if w.framing.JSONSingleQuotes {
		framing[0] |= 16
	}
	if w.framing.JSONBareKeys {
		framing[0] |= 32
	}
	if w.framing.UntrustedClientIPHeaders {
		framing[0] |= 64
	}
	if w.framing.RecoverPlaintextCoding {
		framing[0] |= 128
	}
	if w.framing.RestoreLatin1Binary {
		framing[1] |= 1
	}
	if w.framing.ProtobufPart {
		framing[1] |= 2
	}
	return e.index('r', framing, policy, string(b)), true
}

type edgeVector [32]uint8
type edgePoint struct {
	field    edgeID
	branch   uint64
	x        edgeVector
	position uint16
	encoding uint8
}

// Position maps an observation index to the borrowed Base.Regions.Fields,
// followed by Sampled. It retains neither field names nor byte ranges.
func (o EdgeObservation) Position(i int) (int, bool) {
	if uint(i) >= uint(len(o.fields)) {
		return 0, false
	}
	return int(o.fields[i].position), true
}

func quantizeEdge(x float32) byte {
	return byte(min(float32(255), max(float32(0), x*255+.5)))
}

// Derive the same representation on the offline and serving paths.
// Only the compact subset is used, even if detailed collection was enabled.
func (e *HTTPEdge) point(w *HTTPRegionWorkspace, route edgeID, i int, kind byte) (p edgePoint, ok bool) {
	extra := i - len(w.out)
	var f *HTTPRegion
	if extra >= 0 {
		f = &w.sampling.out[extra]
	} else {
		f = &w.out[i]
	}
	p.position = uint16(i)
	m := &w.views.fields[f.Index]
	if f.Identifier || len(f.Name) > 512 || m.component != httpValueOnly || m.truncated || m.overflow || m.broken || m.conflict {
		return p, false
	}
	var c ContentProfile
	if extra >= 0 {
		c = w.sampling.slots[extra].content
	} else if w.content.mode != ContentOff {
		c, ok = w.RegionContent(i)
		if !ok {
			return p, false
		}
	} else {
		slot := w.top.Finish()[i].Slot
		if slot >= len(w.values.edgeContent) {
			return p, false
		}
		c = w.values.edgeContent[slot]
	}
	if c.Mixed || c.Mode == ContentOff {
		return p, false
	}
	v := &f.Vector
	x := &c.Vector
	if kind != 0 && (c.Scalar || c.Bytes < 8 || c.Bytes > 4096 || x[1] != 1 || x[47] != 0 || x[89] != 0 ||
		c.Shape&(ShapeOpaque|ShapeToken|ShapeUnsignedToken|ShapeBase64|ShapeURL|ShapePath|ShapeEmail) != 0) {
		return p, false
	}
	// Bind the method, normalized path, enclosing structural parent,
	// container, role and position. A cookie cannot vote for a query value.
	loc := locationIndex(f.Location)
	scope := e.index('p', route, m.parent, "")
	typ := uint64(loc) | uint64(m.container)<<8 | uint64(v.Role())<<16 | uint64(min(m.depth, 255))<<24
	p.field = e.index('f', scope, typ, f.Name)
	// Match the observed family, encoding, shape and presence of peer
	// locations exactly before applying any numerical calibration.
	p.branch = uint64(kind) | uint64(m.layers)<<8 | uint64(c.Shape&e.contentShapes)<<16
	p.encoding = m.layers
	if m.formPlus {
		p.encoding |= 8
	}
	if v[DimURLEncodeDensity] > 0 {
		p.encoding |= 16
	}
	if v[DimEscapeDensity] > 0 {
		p.encoding |= 32
	}
	for j, n := range w.totals.counts {
		if n > 0 {
			p.branch |= 1 << uint(48+j)
		}
	}
	if m.formPlus {
		p.branch |= 1 << 53
	}
	if m.literal {
		p.branch |= 1 << 54
	}
	if kind != 0 {
		a := &w.review[0].Vector
		for j, d := range [...]int{DimValueNewQuotes, DimValueNewSeparators, DimValueEqual, DimValueColon, DimValueGrouping, DimValueQuotes, DimValueBraces, DimValueAmp, DimValueSpace} {
			if a[d] > 0 {
				p.branch |= 1 << uint(55+j)
			}
		}
	}
	z := &p.x
	length := x[0] * 2
	var scores ContentScores
	if c.Scalar {
		length = float32(math.Log2(float64(c.Bytes+1)) / 16)
	} else if x[0] > 0 {
		scores = e.model.scores(x)
	}
	for j, t := range [...]float32{
		length, x[16], v[DimSymbolDensity], x[20], x[22], x[2], x[3], x[81], x[8], x[44], x[45], x[46], x[42], x[43],
		v[DimHTTPParamDecodeDepth], v[DimHTTPParamEncodingFit], v[DimHTTPParamCount], v[DimHTTPParamLocationShare],
		v[DimHTTPParamPeerRisk], v[DimHTTPParamRisk], x[23], x[24], x[26], x[47],
		scores[ContentNatural], scores[ContentDocument], scores[ContentSource], scores[ContentSQL], scores[ContentHTML],
		scores[ContentJSON], scores[ContentConfig], scores[ContentURL],
	} {
		z[j] = quantizeEdge(t)
	}
	return p, true
}

func (e *HTTPEdge) captureFields(o *EdgeObservation, r *HTTPDetection, w *HTTPRegionWorkspace) {
	var ok bool
	o.route, ok = e.route(w)
	if !ok {
		return
	}
	idx, kind := edgeGate(r, w)
	n := len(w.out) + len(w.sampling.out)
	if n > 0 {
		o.fields = make([]edgePoint, 0, n)
	}
	for i := 0; i < n; i++ {
		k := byte(0)
		if i == idx {
			k = kind
		}
		p, ok := e.point(w, o.route, i, k)
		if !ok {
			continue
		}
		o.fields = append(o.fields, p)
		if k != 0 {
			o.eligible = len(o.fields)
		}
	}
	// Coalesce even distinct inputs that have identical visible content
	// measurements. A trusted record group additionally covers derivatives
	// with different measurements. Do not hash or retain raw input here.
	if len(o.fields) == 0 {
		return
	}
	h := sha256.New()
	h.Write(o.route[:])
	for i := range o.fields {
		// For a possible decision change, varying an unrelated peer
		// or enabling extra sampling is not a new validation example.
		if o.eligible != 0 && i+1 != o.eligible {
			continue
		}
		p := &o.fields[i]
		h.Write(p.field[:])
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], p.branch)
		h.Write(b[:])
		h.Write([]byte{p.encoding})
		h.Write(p.x[:])
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	o.sample = edgeID(sum[:16])
}
