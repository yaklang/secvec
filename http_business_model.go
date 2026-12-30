//go:build minirehs_regions

package secvec

import (
	"errors"
	"math"
	"math/bits"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxBusinessCenters    = 8
	maxBusinessLabels     = 256
	maxBusinessLabelBytes = 128
)

// HTTPBusinessExample is an offline, caller-labeled observation. Group
// identifies an independent template or source within a label. All
// derivatives of a request belong in one group. Neither field is read
// from the request. Use non-sensitive labels, which survive fitting.
type HTTPBusinessExample struct {
	Label, Group string
	Observation  HTTPBusinessObservation
}

// HTTPBusinessOptions controls clustering and abstention, independently
// of the security models. Zero fields select defaults. Similarities and
// margins are cosine units, not calibrated probabilities.
type HTTPBusinessOptions struct {
	MaxCenters    int     // per label, 1..8 (default 3)
	MinGroups     int     // per center, at least 2 (default 3)
	MinSimilarity float32 // (0,1] (default 0.85)
	MinMargin     float32 // (0,1] (default 0.075)
}

func (o HTTPBusinessOptions) valid() bool {
	return o.MaxCenters >= 1 && o.MaxCenters <= maxBusinessCenters && o.MinGroups >= 2 && o.MinGroups <= math.MaxInt32 &&
		o.MinSimilarity > 0 && o.MinSimilarity <= 1 && o.MinMargin > 0 && o.MinMargin <= 1
}

func validBusinessLabel(label string) bool {
	return len(label) > 0 && len(label) <= maxBusinessLabelBytes && strings.TrimSpace(label) == label &&
		utf8.ValidString(label) && strings.IndexFunc(label, unicode.IsControl) < 0
}

// HTTPBusinessModel holds read-only, source-balanced spherical centers
// for at most 256 labels. It is safe to share between workers.
type HTTPBusinessModel struct {
	options    HTTPBusinessOptions
	centers    []businessCenter
	joined     uint32
	legacy     bool      // document shape shared the relation block in the first preview
	content    bool      // center on role and value combinations across carriers
	vocabulary *[32]byte // nil for a portable model
}

// BindVocabulary returns a read-only deployment copy that classifies
// observations only under this exact set of business aliases. Nil binds
// the built-in vocabulary. The copy shares immutable centers and retains
// only a fingerprint, not the profile or field names. A binding cannot
// be replaced. Bind the original portable model for each trusted service.
// This checks configuration consistency, not service identity.
func (m *HTTPBusinessModel) BindVocabulary(profile *HTTPProfile) (*HTTPBusinessModel, error) {
	if !m.AcceptsVocabulary(profile) {
		return nil, errors.New("secvec: empty business model or incompatible vocabulary")
	}
	v := profile.vocabulary()
	out := *m
	out.vocabulary = &v
	return &out, nil
}

// AcceptsVocabulary checks a deployment before replay or serving.
// Unbound models accept all vocabularies.
func (m *HTTPBusinessModel) AcceptsVocabulary(profile *HTTPProfile) bool {
	return m.CenterCount() > 0 && (m.vocabulary == nil || *m.vocabulary == profile.vocabulary())
}

type businessCenter struct {
	label    string
	vector   businessVector
	values   businessValues
	ordered  businessPairs
	groups   int
	cohesion float32
}

// CenterCount reports the number of stored modes across all labels.
func (m *HTTPBusinessModel) CenterCount() int {
	if m == nil {
		return 0
	}
	return len(m.centers)
}

// HTTPBusinessCenter describes one mode without exposing training
// records or the model's backing arrays. Its label is caller-supplied.
type HTTPBusinessCenter struct {
	Label    string
	Support  int
	Cohesion float32
}

// Center looks up a one-based index from a match or an aggregate
// benchmark bucket. Use the same frozen model as the original run.
// Index zero is reserved for observations without a match.
func (m *HTTPBusinessModel) Center(index int) (HTTPBusinessCenter, bool) {
	if index < 1 || index > m.CenterCount() {
		return HTTPBusinessCenter{}, false
	}
	c := &m.centers[index-1]
	return HTTPBusinessCenter{Label: c.label, Support: c.groups, Cohesion: c.cohesion}, true
}

// HTTPBusinessStatus explains why a label was returned or withheld.
type HTTPBusinessStatus uint8

const (
	HTTPBusinessUnknown HTTPBusinessStatus = iota
	HTTPBusinessMatched
	HTTPBusinessIncomplete
	HTTPBusinessSparse
	HTTPBusinessDistant
	HTTPBusinessAmbiguous
	HTTPBusinessVocabularyMismatch
)

func (s HTTPBusinessStatus) String() string {
	switch s {
	case HTTPBusinessMatched:
		return "matched"
	case HTTPBusinessIncomplete:
		return "incomplete"
	case HTTPBusinessSparse:
		return "sparse"
	case HTTPBusinessDistant:
		return "distant"
	case HTTPBusinessAmbiguous:
		return "ambiguous"
	case HTTPBusinessVocabularyMismatch:
		return "vocabulary_mismatch"
	default:
		return "unknown"
	}
}

// Avoid treating rounding at the cosine endpoint as missing support.
func businessCosine(s float32) float32 {
	if s >= 1-1e-6 {
		return 1
	}
	return s
}

// HTTPBusinessMatch describes the nearest center. Label is empty on
// abstention. Support counts independent groups, Cohesion is the mean
// cosine to their center and Margin compares *different* labels.
type HTTPBusinessMatch struct {
	Label                        string
	Status                       HTTPBusinessStatus
	Center                       int // one-based matched mode within this frozen model, zero on abstention
	Support                      int
	Mismatch                     HTTPBusinessSignals // unsupported value kinds or ordered role pairs in the nearest mode
	Similarity, Margin, Cohesion float32
}

// Classify does not allocate or retain the observation. A close but
// unsupported center vetoes a weaker match to another business type.
func (m *HTTPBusinessModel) Classify(o *HTTPBusinessObservation) HTTPBusinessMatch {
	if o == nil || !o.complete {
		return HTTPBusinessMatch{Status: HTTPBusinessIncomplete}
	}
	if m != nil && m.vocabulary != nil && *m.vocabulary != o.vocabulary {
		return HTTPBusinessMatch{Status: HTTPBusinessVocabularyMismatch}
	}
	if o.conflict || m != nil && m.content && o.mixedPair {
		return HTTPBusinessMatch{Status: HTTPBusinessAmbiguous}
	}
	if !o.hasData || m.CenterCount() == 0 {
		return HTTPBusinessMatch{}
	}
	var scratch businessVector
	input := m.project(o, &scratch)
	if input == nil {
		return HTTPBusinessMatch{}
	}
	best, second, at := m.nearestMeasure(input)
	c := &m.centers[at]
	out := HTTPBusinessMatch{Similarity: best, Margin: best - second, Support: c.groups, Cohesion: c.cohesion}
	out.Mismatch = c.values.mismatch(m.observedValues(o))
	if m.content {
		out.Mismatch |= c.ordered.mismatch(o.observedPairs())
	}
	switch {
	case best < m.options.MinSimilarity:
		out.Status = HTTPBusinessDistant
	case c.groups < m.options.MinGroups || c.cohesion < m.options.MinSimilarity:
		out.Status = HTTPBusinessSparse
	case out.Margin < m.options.MinMargin || out.Mismatch != 0 || m.unresolved(o, c):
		out.Status = HTTPBusinessAmbiguous
	default:
		out.Status, out.Label, out.Center = HTTPBusinessMatched, c.label, at+1
	}
	return out
}

// nearestMeasure is independent of the observation and label policy.
// The caller has checked the input and the nonempty center list.
func (m *HTTPBusinessModel) nearestMeasure(input *businessVector) (float32, float32, int) {
	// Most requests occupy only a small fraction of the projection.
	// Amortize indexing over several centers. Visit nonzero dimensions
	// in exactly the same order as the dense inner product.
	var active [bizSize]uint8
	n := 0
	if len(m.centers) >= 4 {
		for i, x := range input[:] {
			active[n] = uint8(i)
			if x != 0 {
				n++
			}
		}
	}
	// Share each input load across four independent dot products.
	// Preserve both coordinate order and center order for exact ties.
	var scores [4]float32
	end := len(m.centers) &^ 3
	best, second, at := float32(-1), float32(0), 0
	for i := range m.centers {
		c := &m.centers[i]
		var s float32
		if n == 0 || n > bizSize/2 {
			s = DotSlice(input[:], c.vector[:])
		} else if i < end {
			if i%4 == 0 {
				block := m.centers[i : i+4]
				var s0, s1, s2, s3 float32
				for _, j := range active[:n] {
					x := input[j]
					s0 += x * block[0].vector[j]
					s1 += x * block[1].vector[j]
					s2 += x * block[2].vector[j]
					s3 += x * block[3].vector[j]
				}
				scores = [4]float32{s0, s1, s2, s3}
			}
			s = scores[i%4]
		} else {
			for _, j := range active[:n] {
				s += input[j] * c.vector[j]
			}
		}
		s = businessCosine(s)
		if s > best {
			if c.label != m.centers[at].label {
				second = max(second, best)
			}
			best, at = s, i
		} else if c.label != m.centers[at].label {
			second = max(second, s)
		}
	}
	return best, second, at
}

// An extra timestamp is common. It is ambiguous only if its own object
// contains half of another learned combination and this center has no
// evidence of the extra role occurring alone.
func (m *HTTPBusinessModel) unresolved(o *HTTPBusinessObservation, c *businessCenter) bool {
	if m.joined == 0 {
		return false
	}
	for i, mask := range o.dangling {
		for ; mask != 0; mask &= mask - 1 {
			key := bits.TrailingZeros16(mask)
			if m.joined&(1<<businessEdge(i, key/2)) != 0 && c.vector[bizUnpaired+key] == 0 {
				return true
			}
		}
	}
	return false
}

// FitHTTPBusiness builds a detached model from trusted offline examples.
// Include only complete observations with data beyond path and headers.
// Keep a group in one dataset split and choose support and distance
// limits on separate calibration data.
// Duplicates within a group do not change its weight or direction.
func FitHTTPBusiness(examples []HTTPBusinessExample, opt HTTPBusinessOptions) (*HTTPBusinessModel, error) {
	return fitHTTPBusiness(examples, opt, false)
}

// FitHTTPBusinessContent groups operations by field roles, value shapes
// and local relationships across transports. Use it when the same
// application accepts multiple wire formats. It shares the support and
// abstention rules of FitHTTPBusiness. No security decision uses the label.
func FitHTTPBusinessContent(examples []HTTPBusinessExample, opt HTTPBusinessOptions) (*HTTPBusinessModel, error) {
	return fitHTTPBusiness(examples, opt, true)
}

func (m *HTTPBusinessModel) project(o *HTTPBusinessObservation, dst *businessVector) *businessVector {
	if m.content {
		return o.projectContent(dst)
	}
	return o.project(dst, m.legacy)
}

func fitHTTPBusiness(examples []HTTPBusinessExample, opt HTTPBusinessOptions, content bool) (*HTTPBusinessModel, error) {
	if opt.MaxCenters == 0 {
		opt.MaxCenters = 3
	}
	if opt.MinGroups == 0 {
		opt.MinGroups = 3
	}
	if opt.MinSimilarity == 0 {
		opt.MinSimilarity = .85
	}
	if opt.MinMargin == 0 {
		opt.MinMargin = .075
	}
	if len(examples) == 0 || len(examples) > math.MaxInt32 || !opt.valid() {
		return nil, errors.New("secvec: invalid business options or empty sample set")
	}
	order := make([]int, len(examples))
	m := &HTTPBusinessModel{options: opt, content: content}
	vectors := make([]*businessVector, len(examples))
	storage := make([]businessVector, len(examples))
	for i := range examples {
		e := &examples[i]
		if !e.Observation.complete || !e.Observation.hasData || e.Observation.conflict || content && e.Observation.mixedPair ||
			!validBusinessLabel(e.Label) || strings.TrimSpace(e.Group) == "" {
			return nil, errors.New("secvec: incomplete or conflicting business data, invalid label or missing group")
		}
		order[i] = i
		vectors[i] = m.project(&e.Observation, &storage[i])
		if vectors[i] == nil {
			return nil, errors.New("secvec: missing business content")
		}
	}
	slices.SortFunc(order, func(i, j int) int {
		a, b := &examples[i], &examples[j]
		if a.Label != b.Label {
			return strings.Compare(a.Label, b.Label)
		}
		if a.Group != b.Group {
			return strings.Compare(a.Group, b.Group)
		}
		return slices.Compare(vectors[i][:], vectors[j][:])
	})
	var groups []businessVector
	var kinds []businessValues
	var patterns []businessPairs
	for labels := 0; len(order) > 0; labels++ {
		if labels >= maxBusinessLabels {
			return nil, errors.New("secvec: too many business labels")
		}
		label := examples[order[0]].Label
		groups = groups[:0]
		kinds = kinds[:0]
		patterns = patterns[:0]
		for len(order) > 0 && examples[order[0]].Label == label {
			group := examples[order[0]].Group
			var sum businessVector
			var values businessValues
			var ordered businessPairs
			var prev *businessVector
			for len(order) > 0 {
				e := &examples[order[0]]
				if e.Label != label || e.Group != group {
					break
				}
				v := vectors[order[0]]
				values.add(m.observedValues(&e.Observation))
				if content {
					for i, mask := range e.Observation.observedPairs() {
						ordered[i] |= mask
					}
				}
				if prev == nil || *prev != *v {
					sum.add(v)
					prev = v
				}
				order = order[1:]
			}
			scaleBusiness(sum[:], 1)
			groups = append(groups, sum)
			kinds = append(kinds, values)
			if content {
				patterns = append(patterns, ordered)
			}
		}
		m.fitLabel(strings.Clone(label), groups, kinds, patterns)
	}
	return m, nil
}

func (v *businessVector) add(x *businessVector) {
	for i := range v {
		v[i] += x[i]
	}
}

func nearestBusiness(x *businessVector, centers []businessVector) (int, float32) {
	best, score := 0, float32(-1)
	for i := range centers {
		if s := DotSlice(x[:], centers[i][:]); s > score {
			best, score = i, s
		}
	}
	return best, score
}

// Start at the group nearest the class mean. A group outside every
// existing radius can seed another mode. Use deterministic ties and
// bounded spherical Lloyd iterations. Each group casts exactly one vote.
func (m *HTTPBusinessModel) fitLabel(label string, groups []businessVector, kinds []businessValues, patterns []businessPairs) {
	var mean businessVector
	for i := range groups {
		mean.add(&groups[i])
	}
	first, _ := nearestBusiness(&mean, groups)
	centers := []businessVector{groups[first]}
	for len(centers) < min(m.options.MaxCenters, len(groups)) {
		far, low := -1, m.options.MinSimilarity
		for i := range groups {
			_, s := nearestBusiness(&groups[i], centers)
			if s < low && s < 1-1e-6 {
				low, far = s, i
			}
		}
		if far < 0 {
			break
		}
		centers = append(centers, groups[far])
	}
	assign := make([]uint8, len(groups))
	sum := make([]businessVector, len(centers))
	count := make([]int, len(centers))
	for round := 0; round < 12; round++ {
		clear(sum)
		clear(count)
		changed := false
		for i := range groups {
			j, _ := nearestBusiness(&groups[i], centers)
			changed = changed || assign[i] != uint8(j)
			assign[i] = uint8(j)
			sum[j].add(&groups[i])
			count[j]++
		}
		for j := range centers {
			if count[j] != 0 {
				centers[j] = sum[j]
				scaleBusiness(centers[j][:], 1)
			}
		}
		if round > 0 && !changed {
			break
		}
	}
	for j, n := range count {
		if n == 0 {
			continue
		}
		length := math.Sqrt(float64(DotSlice(sum[j][:], sum[j][:])))
		m.centers = append(m.centers, businessCenter{
			label: label, vector: centers[j], groups: n,
			cohesion: businessCosine(float32(length / float64(n))),
		})
		if n < m.options.MinGroups || m.centers[len(m.centers)-1].cohesion < m.options.MinSimilarity {
			continue
		}
		m.centers[len(m.centers)-1].values.learn(kinds, assign, j, m.options.MinGroups)
		if m.content {
			m.centers[len(m.centers)-1].ordered.learn(patterns, assign, j, m.options.MinGroups)
		}
		var seen [bizSize - bizJoined]int
		for i := range groups {
			if int(assign[i]) != j {
				continue
			}
			for k, val := range groups[i][bizJoined:] {
				if val > 0 {
					seen[k]++
				}
			}
		}
		for k, count := range seen {
			if count >= m.options.MinGroups && count*2 >= n {
				m.joined |= 1 << k
			}
		}
	}
}
