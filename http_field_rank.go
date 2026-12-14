//go:build minirehs_regions

package secvec

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"

	"github.com/yaklang/minirehs/ragel"
)

const maxFieldRankPairs = 5

// HTTPFieldRankModel is a parallel content ranker for retained values.
// Each pair has a field model and a lexical reference. Their inputs
// share the same scan and field index. Neither consumes request scores,
// ranks, outcomes, route names or the vectors of other fields.
type HTTPFieldRankModel struct {
	pairs []fieldRankPair
}
type fieldRankPair struct {
	wire, profile *httpForest
}

// DecodeHTTPFieldRankModel accepts a trusted SVFRNK01 bundle. A little-
// endian uint32 pair count is followed by pairs of length-prefixed
// SVFWIR01 and SVFLEX01 forests (uint32 lengths). Each forest has its
// own checksum, and the final SHA-256 covers the entire preceding body.
// This detects damage. Authenticity must be established by the caller.
func DecodeHTTPFieldRankModel(data []byte) (*HTTPFieldRankModel, error) {
	invalid := errors.New("secvec: invalid HTTP field rank model")
	if len(data) < 12+sha256.Size || len(data) > 4<<20 || string(data[:8]) != "SVFRNK01" {
		return nil, invalid
	}
	b := data[:len(data)-sha256.Size]
	h := sha256.Sum256(b)
	if !bytes.Equal(data[len(b):], h[:]) {
		return nil, invalid
	}
	n := binary.LittleEndian.Uint32(b[8:])
	if n == 0 || n > maxFieldRankPairs || n%2 == 0 {
		return nil, invalid
	}
	b = b[12:]
	read := func(magic string, width int) *httpForest {
		if len(b) < 4 {
			return nil
		}
		size := binary.LittleEndian.Uint32(b)
		b = b[4:]
		if size > uint32(len(b)) {
			return nil
		}
		f, err := decodeHTTPForest(b[:size], magic, width, width)
		if err != nil {
			return nil
		}
		b = b[size:]
		return f
	}
	m := &HTTPFieldRankModel{pairs: make([]fieldRankPair, n)}
	for i := range m.pairs {
		a := read("SVFWIR01", 128)
		if a == nil {
			return nil, invalid
		}
		c := read("SVFLEX01", 88)
		if c == nil {
			return nil, invalid
		}
		m.pairs[i] = fieldRankPair{a, c}
	}
	if len(b) != 0 {
		return nil, invalid
	}
	return m, nil
}

// FieldRankStructure returns the observer configuration used for training.
// Install once with HTTPRegionWorkspace.SetStructureOptions before scanning.
// A visit callback and additional observation budgets are optional.
func FieldRankStructure() HTTPStructureOptions {
	return HTTPStructureOptions{Mode: HTTPStructureAll, Track: ragel.SyntaxOptions{
		Languages: ragel.SyntaxAll, IncludeBase64: true, InnerLanguages: ragel.SyntaxAll, Sequence: true, FieldProfile: true,
	}}
}

// HTTPFieldRank describes one value. WireMargin is the median distance
// to the weak cut on field vectors with ordered transitions. ProfileMargin
// uses the median distance to the decision cut of lexical references with
// declared-view byte statistics. Distances are in each forest's own units.
// When the decoder is a hypothesis, AlternateMargin applies the lexical
// references to the original prefix too. A nonnegative margin includes
// ties. No margin is a probability. A fast scalar has no syntax input
// and receives no score. An unavailable result supplies no evidence.
type HTTPFieldRank struct {
	Available       bool          `json:"available"`
	Scalar          bool          `json:"scalar"`
	Hypothesis      bool          `json:"hypothesis"`
	Limited         bool          `json:"limited"`
	Index           int           `json:"index"`
	Location        ParamLocation `json:"location,omitempty"`
	WireMargin      float64       `json:"wire_margin"`
	ProfileMargin   float64       `json:"profile_margin"`
	AlternateMargin float64       `json:"alternate_margin"`
}

// SupportsRisk reports any nonnegative margin for this value. Limited
// observations can carry positive evidence. A false result alone does
// not establish coverage or a safe disposition.
func (r HTTPFieldRank) SupportsRisk() bool {
	return r.Available && (r.WireMargin >= 0 || r.ProfileMargin >= 0 || r.Hypothesis && r.AlternateMargin >= 0)
}

// HTTPFieldRanking summarizes retained values after selection. Wire and
// Profile are the maxima of their respective per-field medians. They
// can be different fields, and must not be joined into a single witness.
// Alternate only competes among fields with a decoder hypothesis.
// Ties keep the earlier selected field. No raw values or workspace
// references are retained.
type HTTPFieldRanking struct {
	Values      int           `json:"values"`
	Scalars     int           `json:"scalars"`
	Scored      int           `json:"scored"`
	Limited     int           `json:"limited"`
	Hypotheses  int           `json:"hypotheses"`
	Identifiers int           `json:"identifiers"`
	Wire        HTTPFieldRank `json:"wire"`
	Profile     HTTPFieldRank `json:"profile"`
	Alternate   HTTPFieldRank `json:"alternate"`
}

// Covered checks the selected values only. Request coverage, selection
// loss and uncertainty about the application codec remain independent.
func (r HTTPFieldRanking) Covered() bool {
	return r.Values > 0 && r.Scored == r.Values && r.Limited == 0 && r.Wire.Available && r.Profile.Available
}

// SupportsRisk reports any positive observation among selected values.
func (r HTTPFieldRanking) SupportsRisk() bool {
	return r.Wire.SupportsRisk() || r.Profile.SupportsRisk() || r.Alternate.SupportsRisk()
}

// Keep the original activation, document and escape coordinates. Change
// only morphology and the signed transition and sketch blocks. This is a
// projection of the observed bytes, not a second payload classification.
func fieldRankVectors(v *HTTPParamVector, p *StructureProjection) (wire [128]float32, profile [88]float32) {
	copy(wire[:88], v[:88])
	copy(wire[88:104], p.Sequence[16:32])
	copy(wire[104:120], p.Sequence[48:64])
	copy(wire[120:], p.Sequence[80:88])
	copy(profile[:], v[:88])
	f := &p.Field
	profile[6] = f[20]
	profile[7] = min(1, (f[7]+f[8]*(1-f[19]))*2.5)
	profile[8], profile[9] = f[0], f[1]
	profile[11], profile[12] = f[3], f[9]
	profile[13], profile[14] = min(1, f[16]*1.6), f[17]
	profile[15], profile[16] = min(1, f[18]*1.4), min(1, f[14]*4.5)
	copy(profile[40:60], f[24:44])
	return
}

func (m *HTTPFieldRankModel) score(v *HTTPRegion, p *StructureProjection) (r HTTPFieldRank) {
	r.Index, r.Location = v.Index, v.Location
	r.Hypothesis = p.FieldIsHypothesis()
	r.Limited = p.Limited()
	if !p.Field.Complete() || !p.Field.HasSequence() || p.Sequence[92] != 1 {
		return r
	}
	wire, profile := fieldRankVectors(&v.Vector, p)
	var a, b, alt [maxFieldRankPairs]float64
	for j, f := range m.pairs {
		a[j] = f.wire.margin(wire[:]) - f.wire.weak
		b[j] = f.profile.margin(profile[:]) - f.profile.decision
		if r.Hypothesis {
			alt[j] = f.profile.margin(v.Vector[:88]) - f.profile.decision
		}
	}
	n := len(m.pairs)
	slices.Sort(a[:n])
	slices.Sort(b[:n])
	r.Available = true
	r.WireMargin, r.ProfileMargin = a[n/2], b[n/2]
	if r.Hypothesis {
		slices.Sort(alt[:n])
		r.AlternateMargin = alt[n/2]
	}
	return r
}

// RankSelected consumes the workspace immediately after a successful
// detection. Configure FieldRankStructure first. Use before workspace
// changes or reuse. The optional visitor receives one detached record
// per selected value, including unavailable observations. Do not reenter
// the workspace. No field is rescanned, and no detection is changed.
func (m *HTTPFieldRankModel) RankSelected(w *HTTPRegionWorkspace, visit func(HTTPFieldRank)) (HTTPFieldRanking, error) {
	var out HTTPFieldRanking
	if m == nil || len(m.pairs) == 0 {
		return out, errors.New("secvec: HTTP field rank model required")
	}
	if w == nil || w.structure == nil {
		return out, errors.New("secvec: HTTP field observations required")
	}
	c := w.structure.options
	if c.Mode != HTTPStructureAll || c.CookiePercent || c.Track != FieldRankStructure().Track {
		return out, errors.New("secvec: incompatible field rank observation schema")
	}
	for j := range w.out {
		v := &w.out[j]
		if uint(v.Index) >= uint(len(w.views.fields)) {
			return HTTPFieldRanking{}, errors.New("secvec: missing field rank metadata")
		}
		if v.Identifier {
			out.Identifiers++
			continue
		}
		out.Values++
		r := HTTPFieldRank{Index: v.Index, Location: v.Location}
		a := &w.views.fields[v.Index]
		if a.component != httpValueOnly || a.broken || a.truncated || a.unfolded || a.conflict || a.overflow || a.noTrack {
			r.Limited = true
		} else if a.fastScalar {
			out.Scalars++
			r.Scalar = true
		} else if p, ok := w.RegionStructure(j); ok {
			r = m.score(v, &p)
		}
		if r.Hypothesis {
			out.Hypotheses++
		}
		if r.Limited {
			out.Limited++
		}
		if r.Available {
			out.Scored++
			if !out.Wire.Available || r.WireMargin > out.Wire.WireMargin {
				out.Wire = r
			}
			if !out.Profile.Available || r.ProfileMargin > out.Profile.ProfileMargin {
				out.Profile = r
			}
			if r.Hypothesis && (!out.Alternate.Available || r.AlternateMargin > out.Alternate.AlternateMargin) {
				out.Alternate = r
			}
		}
		if visit != nil {
			visit(r)
		}
	}
	return out, nil
}
