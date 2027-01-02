//go:build minirehs_regions

package secvec

import (
	"errors"
	"math"
	"sync/atomic"
)

// EdgeLimits bounds each of the observed, trusted and candidate field
// tables, and the total feedback ledger. Zero selects the defaults.
// A learner and a validation stream each have one writer. Neither runs
// on the serving path. Use a new learner for a new time window.
type EdgeLimits struct {
	Fields, Records, PerSource int
}

const (
	// EdgeMaxFields bounds each learner table and each checkpoint.
	EdgeMaxFields  = 65536
	maxEdgeRecords = 1 << 20
)

var (
	ErrEdgeMismatch   = errors.New("secvec: mismatched or empty edge observation")
	ErrEdgeIncomplete = errors.New("secvec: cannot learn from incomplete coverage")
	ErrEdgeProtected  = errors.New("secvec: protected evidence cannot train a benign exception")
	ErrEdgeDuplicate  = errors.New("secvec: edge group or quantized example already used")
	ErrEdgeLimit      = errors.New("secvec: edge learning capacity reached")
	ErrEdgeFeedback   = errors.New("secvec: explicit feedback label, source and group required")
	ErrEdgeVeto       = errors.New("secvec: an attack or a saturated veto ledger blocks the candidate")
)

// EdgeLabel has no implicit benign default.
type EdgeLabel uint8

const (
	EdgeBenign EdgeLabel = iota + 1
	EdgeAttack
)

// EdgeFeedback must come from an authorized out-of-band source. Group
// identifies the original example AND all its derivatives across sources
// and splits. Source identifies the independent producer, not a request ID,
// IP address, user-supplied header or a random shard.
type EdgeFeedback struct {
	Label         EdgeLabel
	Source, Group string
}

type edgeLedger struct {
	groups, samples map[edgeID]struct{}
	sources         map[edgeID]int
}

func newEdgeLedger() edgeLedger {
	return edgeLedger{make(map[edgeID]struct{}), make(map[edgeID]struct{}), make(map[edgeID]int)}
}

func (e *HTTPEdge) identities(f EdgeFeedback) (source, group edgeID, err error) {
	if f.Label != EdgeBenign && f.Label != EdgeAttack || len(f.Source) == 0 || len(f.Group) == 0 || len(f.Source) > 512 || len(f.Group) > 512 {
		return source, group, ErrEdgeFeedback
	}
	return e.index('s', edgeID{}, 0, f.Source), e.index('g', edgeID{}, 0, f.Group), nil
}

func (l *edgeLedger) seen(group, sample edgeID) bool {
	_, g := l.groups[group]
	_, s := l.samples[sample]
	return g || s
}
func (l *edgeLedger) add(source, group, sample edgeID, limits EdgeLimits) error {
	if l.seen(group, sample) {
		return ErrEdgeDuplicate
	}
	if len(l.groups) >= limits.Records || l.sources[source] >= limits.PerSource {
		return ErrEdgeLimit
	}
	l.groups[group] = struct{}{}
	l.samples[sample] = struct{}{}
	l.sources[source]++
	return nil
}

type edgeMoments struct {
	count            uint32
	encodings        uint64
	locations        uint32
	shapes           uint32
	mean, m2, recent [len(edgeVector{})]float32
}

func (m *edgeMoments) add(p *edgePoint) {
	// Keep the recent window responsive even in a long-lived observer.
	// Beyond float32's useful precision, continue with bounded weight.
	if m.count < ^uint32(0) {
		m.count++
	}
	m.encodings |= 1 << p.encoding
	m.locations |= 1 << ((p.branch >> 48) & 31)
	m.shapes |= uint32(p.branch >> 16)
	rate := 1 / float32(min(m.count, 1<<20))
	for j, b := range p.x {
		value := float32(b) / 255
		delta := value - m.mean[j]
		m.mean[j] += rate * delta
		if m.count > 1<<20 {
			m.m2[j] *= 1 - rate
		}
		m.m2[j] += delta * (value - m.mean[j])
		m.recent[j] += max(rate, 1./32) * (value - m.recent[j])
	}
}

// EdgeDistribution is advisory. Length is log2(1+bytes)/16, entropy is
// bits per byte / 8. Content scores are independent, not a distribution
// summing to one. Drift is the largest absolute change between the recent
// exponential mean and the full window in normalized coordinates.
type EdgeDistribution struct {
	Count                                                             uint32
	Length, Entropy, SymbolDensity, ConditionalEntropy, EncodingDepth float32
	LengthVariance, EntropyVariance, Drift                            float32
	Natural, Document, Source, SQL, HTML, JSON, Config, URL           float32
	// NewEncoding, NewPeerSet and NewShape compare this sample with
	// the distribution before any update. They never change its verdict.
	NewEncoding, NewPeerSet, NewShape bool
}

func (m *edgeMoments) describe(p *edgePoint) EdgeDistribution {
	if m == nil {
		return EdgeDistribution{}
	}
	v := &m.mean
	s := float32(max(2, min(m.count, 1<<20)) - 1)
	d := EdgeDistribution{Count: m.count, Length: v[0], Entropy: v[1], SymbolDensity: v[2], ConditionalEntropy: v[4],
		NewEncoding: m.encodings&(1<<p.encoding) == 0, NewPeerSet: m.locations&(1<<((p.branch>>48)&31)) == 0, NewShape: uint32(p.branch>>16)&^m.shapes != 0,
		EncodingDepth: v[14], LengthVariance: m.m2[0] / s, EntropyVariance: m.m2[1] / s,
		Natural: v[24], Document: v[25], Source: v[26], SQL: v[27], HTML: v[28], JSON: v[29], Config: v[30], URL: v[31]}
	for j, a := range m.recent {
		d.Drift = max(d.Drift, float32(math.Abs(float64(a-v[j]))))
	}
	return d
}

type edgeIndex struct {
	field  edgeID
	branch uint64
}

// EdgeLearner contains no request buffers. The statistical, trusted and
// veto tables have separate budgets. Filling Observe cannot displace
// feedback or create a serving exception.
type EdgeLearner struct {
	edge              *HTTPEdge
	limits            EdgeLimits
	observed, trusted map[edgeID]*edgeMoments
	ledger            edgeLedger
	buckets           map[edgeIndex]*edgeBucket
	candidates        map[edgeID]bool
	veto              map[edgeID]bool
	blocked           bool
	revision          *atomic.Uint64
}

func (e *HTTPEdge) NewLearner(limits EdgeLimits) (*EdgeLearner, error) {
	if limits.Fields == 0 {
		limits.Fields = 2048
	}
	if limits.Records == 0 {
		limits.Records = 65536
	}
	if limits.PerSource == 0 {
		limits.PerSource = max(1, limits.Records/2)
	}
	if e == nil || e.detector == nil || limits.Fields < 1 || limits.Fields > EdgeMaxFields || limits.Records < 1 || limits.Records > maxEdgeRecords ||
		limits.PerSource < 1 || limits.PerSource > limits.Records {
		return nil, errors.New("secvec: invalid edge or learning bounds")
	}
	return &EdgeLearner{edge: e, limits: limits, observed: make(map[edgeID]*edgeMoments), trusted: make(map[edgeID]*edgeMoments),
		revision: new(atomic.Uint64), ledger: newEdgeLedger(), buckets: make(map[edgeIndex]*edgeBucket),
		candidates: make(map[edgeID]bool), veto: make(map[edgeID]bool)}, nil
}

// EdgeCounts reports occupied entries, including ineligible buckets.
type EdgeCounts struct {
	ObservedFields, TrustedFields, Records, Sources, Buckets, Vetoes int
	Blocked                                                          bool
}

func (l *EdgeLearner) Counts() EdgeCounts {
	return EdgeCounts{len(l.observed), len(l.trusted), len(l.ledger.samples), len(l.ledger.sources), len(l.buckets), len(l.veto), l.blocked}
}

func (e *HTTPEdge) check(o EdgeObservation) error {
	if e == nil || o.domain != e.domain || e.detector == nil {
		return ErrEdgeMismatch
	}
	if o.incomplete {
		return ErrEdgeIncomplete
	}
	if len(o.fields) == 0 {
		return ErrEdgeMismatch
	}
	return nil
}

// Distribution looks up the observation's i-th usable field, in retained
// order excluding keys and mixed or unusable values. An unknown field has
// count zero. Neither table authorizes a pass.
func (l *EdgeLearner) Distribution(o EdgeObservation, i int) (observed, trusted EdgeDistribution, err error) {
	if err = l.edge.check(o); err != nil {
		return
	}
	if uint(i) >= uint(len(o.fields)) {
		err = ErrEdgeMismatch
		return
	}
	p := &o.fields[i]
	return l.observed[p.field].describe(p), l.trusted[p.field].describe(p), nil
}

func (l *EdgeLearner) update(table map[edgeID]*edgeMoments, o EdgeObservation) int {
	n := 0
	for i := range o.fields {
		p := &o.fields[i]
		m := table[p.field]
		if m == nil {
			if len(table) >= l.limits.Fields {
				continue
			}
			m = new(edgeMoments)
			table[p.field] = m
		}
		m.add(p)
		n++
	}
	return n
}

// Observe counts only complete, usable fields. The return value excludes
// unseen fields beyond capacity. It never writes the trusted ledger.
func (l *EdgeLearner) Observe(o EdgeObservation) (int, error) {
	if err := l.edge.check(o); err != nil {
		return 0, err
	}
	return l.update(l.observed, o), nil
}

// Feedback consumes a detached observation without running a scanner.
// An attack veto takes precedence over a duplicate, exhausted source or
// full ledger. A new veto on a candidate field revokes in-memory models
// from this learner. Durable revocation requires rollback and saving the
// new high-water mark. Restored releases have no link to the old learner.
func (l *EdgeLearner) Feedback(o EdgeObservation, f EdgeFeedback) error {
	if err := l.edge.check(o); err != nil {
		return err
	}
	source, group, err := l.edge.identities(f)
	if err != nil {
		return err
	}
	if f.Label == EdgeAttack {
		revoke := false
		for _, p := range o.fields {
			if l.veto[p.field] {
				continue
			}
			if len(l.veto) >= l.limits.Fields {
				l.blocked = true
				break
			}
			l.veto[p.field] = true
			// A successful serving exception requires a matching weak
			// field. Keep unrelated feedback off the release path.
			revoke = revoke || l.candidates[p.field]
		}
		if revoke || l.blocked {
			l.revision.Add(1)
		}
		return l.ledger.add(source, group, o.sample, l.limits)
	}
	if o.alert || o.policy || o.review && !o.Eligible() {
		return ErrEdgeProtected
	}
	if l.blocked {
		return ErrEdgeVeto
	}
	var key edgeIndex
	if o.Eligible() {
		p := &o.fields[o.eligible-1]
		key = edgeIndex{p.field, p.branch}
		if l.veto[p.field] {
			return ErrEdgeVeto
		}
		if l.buckets[key] == nil && len(l.buckets) >= l.limits.Fields {
			return ErrEdgeLimit
		}
	}
	if err = l.ledger.add(source, group, o.sample, l.limits); err != nil {
		return err
	}
	l.update(l.trusted, o)
	if o.Eligible() {
		p := &o.fields[o.eligible-1]
		b := l.buckets[key]
		if b == nil {
			b = new(edgeBucket)
			l.buckets[key] = b
			l.candidates[key.field] = true
		}
		b.add(source, p.x)
	}
	return nil
}
