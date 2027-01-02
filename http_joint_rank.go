//go:build minirehs_regions

package secvec

import (
	"errors"
	"math"
	"slices"
)

const jointRankWidth = 336

// HTTPJointRankModel ranks content in retained HTTP values. Each replica
// was trained on original documents and their field representations.
// No decision, rank, field name, route or application ID enters a tree.
// The immutable model may be shared by independent workspaces.
type HTTPJointRankModel struct {
	forests []*httpForest
}

// DecodeHTTPJointRankModel reads a trusted SVJRNK01 bundle with 1, 3 or
// 5 length-prefixed SVJROL01 forests, framed as for SVPRNK02. Split
// coordinates are little-endian uint16, with 65535 reserved for leaves.
// The checksums detect corruption and do not authenticate the source.
func DecodeHTTPJointRankModel(data []byte) (*HTTPJointRankModel, error) {
	b, n := rankHeader(data, "SVJRNK01")
	invalid := errors.New("secvec: invalid joint HTTP ranking model")
	if n == 0 {
		return nil, invalid
	}
	m := &HTTPJointRankModel{forests: make([]*httpForest, n)}
	for i := range m.forests {
		f := b.next("SVJROL01", jointRankWidth)
		if f == nil || f.weak != f.decision || f.weak != f.high {
			return nil, invalid
		}
		m.forests[i] = f
	}
	if len(b) != 0 {
		return nil, invalid
	}
	return m, nil
}

// JointRankStructure returns the observation profile for DetectRankedResultInto.
// Install it with HTTPRegionWorkspace.SetStructureOptions before use.
func JointRankStructure() HTTPStructureOptions {
	o := FieldRankStructure()
	o.Track.MarkupRelations, o.Track.SQLRelations = true, true
	return o
}

// HTTPJointField describes one retained value. Margin is the median
// distance to the replicas' individual support cuts. For a speculative
// Cookie interpretation the wire form has a separate Alternative margin.
// Support is the larger of the two, after taking each median independently.
type HTTPJointField struct {
	Available   bool          `json:"available"`
	Index       int           `json:"index"`
	Rank        int           `json:"rank"`
	Location    ParamLocation `json:"location,omitempty"`
	Margin      float64       `json:"margin"`
	Hypothesis  bool          `json:"hypothesis"`
	Alternative float64       `json:"alternative"`
	Support     float64       `json:"support"`
}

// HTTPJointRanking describes all selected values. Scalars have a
// recognized fast path and no structural margin. Unavailable counts
// other values without full observations. Best can be a sibling of the
// attributed field. Neither it nor its location replaces that evidence.
// Applied means that the observation qualified for a support check.
// A nonnegative margin preserves the request's position among alerts.
// RequestScore retains the original first-stage request score.
type HTTPJointRanking struct {
	RequestScore float64        `json:"request_score"`
	Values       int            `json:"values"`
	Scalars      int            `json:"scalars"`
	Scored       int            `json:"scored"`
	Unavailable  int            `json:"unavailable"`
	Hypotheses   int            `json:"hypotheses"`
	Identifiers  int            `json:"identifiers"`
	Best         HTTPJointField `json:"best"`
	Applied      bool           `json:"applied"`
}

// HTTPJointVector holds the joint ranker's declared or original view.
// A value copy preserves a projection before trying the other view.
type HTTPJointVector [jointRankWidth]float32

// The declared relation block contains 32 element and 40 query
// coordinates. The parallel block pools each coordinate over that
// interpretation and the two heuristic tracks. Keep these separate so
// the model can distinguish direct support from a decoding hypothesis.
func (x *HTTPJointVector) relations(p *StructureProjection, raw bool) {
	m, q := p.Markup[:], p.SQLRoles[:]
	if !raw && m[MarkupWidth] == 1 {
		m = m[MarkupWidth:]
	}
	if !raw && q[SQLRoleWidth+32] == 1 {
		q = q[SQLRoleWidth:]
	}
	copy(x[192:224], m[4:36])
	copy(x[224:256], q[:32])
	copy(x[256:264], q[36:44])
	copy(x[264:], x[192:264])
	for _, t := range [...]int{int(StructureNormalized), int(StructureBase64)} {
		for i, v := range p.Markup[t*MarkupWidth:][4:36] {
			x[264+i] = max(x[264+i], v)
		}
		sql := p.SQLRoles[t*SQLRoleWidth:]
		for i, v := range sql[:32] {
			x[296+i] = max(x[296+i], v)
		}
		for i, v := range sql[36:44] {
			x[328+i] = max(x[328+i], v)
		}
	}
}

// Project fills the joint coordinates from the same committed field.
// A missing input clears the destination and returns false.
func (x *HTTPJointVector) Project(v *HTTPParamVector, p *StructureProjection) bool {
	if x == nil {
		return false
	}
	if p == nil || v == nil {
		*x = HTTPJointVector{}
		return false
	}

	wire, profile := p.FieldRankVectors(v)
	x.combine(&wire, &profile, p)
	return true
}

func (x *HTTPJointVector) combine(wire *[128]float32, profile *[88]float32, p *StructureProjection) {
	copy(x[:128], wire[:])
	copy(x[128:139], profile[6:17])
	copy(x[139:159], profile[40:60])
	copy(x[159:192], p.Field[48:81])
	x.relations(p, false)
}

// UseOriginal replaces the interpretation in a vector filled by Project.
// Supply the same field observation. The first 128 entries stay unchanged.
// It returns false without updating the vector on missing input.
func (x *HTTPJointVector) UseOriginal(p *StructureProjection) bool {
	if x == nil || p == nil {
		return false
	}
	copy(x[128:139], x[6:17])
	copy(x[139:159], x[40:60])
	copy(x[159:191], p.Sequence[:32])
	x[191] = p.Vector[0]
	x.relations(p, true)
	return true
}

func (m *HTTPJointRankModel) support(x *HTTPJointVector) float64 {
	var scores [maxRankReplicas]float64
	for j, f := range m.forests {
		scores[j] = f.margin(x[:]) - f.weak
	}
	n := len(m.forests)
	slices.Sort(scores[:n])
	return scores[n/2]
}

// RankField returns the support margins for one retained value. Rank is
// one-based. Provide the region and projection from the same observation.
// This calculation does not change the request verdict or its attribution.
func (m *HTTPJointRankModel) RankField(v *HTTPRegion, rank int, p *StructureProjection) HTTPJointField {
	var r HTTPJointField
	if m == nil || len(m.forests) == 0 || v == nil || v.Identifier || rank < 1 || p == nil || p.Limited() || !p.Field.Complete() || !p.Field.HasSequence() || p.Sequence[92] != 1 ||
		p.Markup[0] != 1 || p.SQLRoles[32] != 1 {
		return r
	}
	var x HTTPJointVector
	x.Project(&v.Vector, p)
	r = HTTPJointField{Available: true, Index: v.Index, Rank: rank, Location: v.Location, Hypothesis: p.FieldIsHypothesis(), Margin: m.support(&x)}
	r.Support = r.Margin
	if r.Hypothesis {
		x.UseOriginal(p)
		r.Alternative = m.support(&x)
		r.Support = max(r.Support, r.Alternative)
	}
	return r
}

func (m *HTTPJointRankModel) rank(w *HTTPRegionWorkspace, r *DetectionResult) HTTPJointRanking {
	var out HTTPJointRanking
	bound := false
	for i := range w.out {
		v := &w.out[i]
		if v.Identifier {
			out.Identifiers++
			continue
		}
		out.Values++
		if uint(v.Index) >= uint(len(w.views.fields)) {
			out.Unavailable++
			continue
		}
		a := &w.views.fields[v.Index]
		if a.component != httpValueOnly || a.broken || a.truncated || a.unfolded || a.conflict || a.overflow || a.noTrack {
			out.Unavailable++
			continue
		}
		if a.fastScalar {
			out.Scalars++
			continue
		}
		var item HTTPJointField
		if p, ok := w.borrowRegionStructure(i); ok {
			item = m.RankField(v, i+1, p)
		}
		if !item.Available {
			out.Unavailable++
			continue
		}
		out.Scored++
		if item.Hypothesis {
			out.Hypotheses++
		}
		if !out.Best.Available || item.Support > out.Best.Support {
			out.Best = item
		}
		if f := r.Evidence.Field; f != nil && f.Index == v.Index && f.Location == v.Location && f.Rank == i+1 && f.Component == "value" {
			bound = true
		}
	}
	out.combine(r, bound)
	return out
}

// Encode the native operating point around 0.5. The request forest
// orders each side. The support cut is trained for corroboration, so
// positive margins do not reorder mutually supported confirmations.
// Other independent sources of evidence retain their native ordering.
func (q *HTTPJointRanking) combine(r *DetectionResult, bound bool) {
	q.RequestScore = r.RiskScore
	r.RiskSource = HTTPJointRisk
	if !r.Alert {
		r.RiskScore = min(.5*q.RequestScore, math.Nextafter(.5, 0))
		return
	}
	r.RiskScore = .5 + .5*q.RequestScore
	if r.Attribution != string(HTTPAlertConfirmation) || !r.Coverage.Complete || r.Review ||
		r.ProtocolAnomaly || r.PolicyViolation != 0 || !bound || !q.Best.Available || q.Unavailable != 0 {
		return
	}
	q.Applied = true
	if q.Best.Support < 0 {
		r.RiskScore = min(sigmoid64(q.Best.Support), math.Nextafter(.5, 0))
	}
}

// DetectRankedResultInto observes a request once and returns the original
// Alert and Review with an optional joint ranking. Configure the workspace
// with JointRankStructure first. At AlertAt=0.5, a request confirmation
// needs support from at least one selected value when the attributed
// value and all non-scalar value peers were fully scored. A missing
// observation preserves the native side of that threshold. Partial
// requests remain incomplete. The zero policy always uses native alerts.
//
// This is a conditional ranking, not a probability. It cannot recover
// native misses at that cut. Use the returned counts to measure coverage
// for a chosen selection configuration before deriving a policy.
func (d *HTTPDetector) DetectRankedResultInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace, input HTTPInputState, model *HTTPJointRankModel) (DetectionResult, HTTPJointRanking, error) {
	if model == nil || len(model.forests) == 0 || w == nil || w.structure == nil ||
		w.structure.options.Mode != HTTPStructureAll || w.structure.options.CookiePercent || w.structure.options.Track != JointRankStructure().Track {
		r := DetectionResult{Review: true}
		r.Coverage.InputBytes = len(raw)
		r.summarize()
		return r, HTTPJointRanking{}, errors.New("secvec: joint ranking requires a model and matching HTTP structure options")
	}
	r, err := d.DetectResultInto(raw, cfg, profile, w, input)
	if err != nil {
		return r, HTTPJointRanking{}, err
	}
	q := model.rank(w, &r)
	return r, q, nil
}
