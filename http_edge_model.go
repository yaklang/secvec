//go:build minirehs_regions

package secvec

import (
	"errors"
	"maps"
	"slices"
	"sync/atomic"
	"time"
)

// EdgeMethod chooses an observed range or a tighter prototype readout.
// Both require confirmed examples of the same weak collision from
// multiple independent sources. Neither learns from passive observations.
type EdgeMethod uint8

const (
	EdgeProfile EdgeMethod = iota + 1
	EdgeIncremental
)

const (
	edgeOrigins    = 4
	edgePerOrigin  = 8
	edgeMinSupport = 3
)

// Deduplicate across origins as well as within an origin. An origin
// cannot vote repeatedly by changing only unrelated sibling fields.
// Limit the influence of ANY origin to an equal share at freeze time.
type edgeOrigin struct {
	id   edgeID
	n    int
	rows [edgePerOrigin]edgeVector
}

type edgeBucket struct{ origins [edgeOrigins]edgeOrigin }

func (b *edgeBucket) add(source edgeID, x edgeVector) {
	idx := -1
	for i := range b.origins {
		o := &b.origins[i]
		if slices.Contains(o.rows[:o.n], x) {
			return
		}
		if o.id == source || o.n == 0 && idx < 0 {
			idx = i
		}
	}
	if idx < 0 {
		return
	}
	o := &b.origins[idx]
	if o.n == len(o.rows) {
		return
	}
	o.id = source
	o.rows[o.n] = x
	o.n++
}

// A compact, immutable local prototype. Confidence is bounded both per
// coordinate and by aggregate squared distance. Distinct deployments may
// use different methods without changing the scanner or base classifier.
type edgeRule struct {
	low, high, center edgeVector
	radius            uint32
}

func edgeDistance(x, y *edgeVector) uint32 {
	var n uint32
	for j, v := range x {
		d := int(v) - int(y[j])
		n += uint32(d * d)
	}
	return n
}

const edgeRadiusLimit = 32 * 32 * uint32(len(edgeVector{}))

func (b *edgeBucket) freeze(method EdgeMethod) (r edgeRule, ok bool) {
	n, origins := edgePerOrigin, 0
	for i := range b.origins {
		if k := b.origins[i].n; k >= edgeMinSupport {
			origins++
			n = min(n, k)
		}
	}
	if origins < 2 {
		return r, false
	}
	var sums [len(edgeVector{})]uint32
	var rows [edgePerOrigin * edgeOrigins]edgeVector
	total := 0
	for i := range b.origins {
		o := &b.origins[i]
		if o.n < n {
			continue
		}
		for _, x := range o.rows[:n] {
			if total == 0 {
				r.low = x
				r.high = x
			}
			for j, v := range x {
				sums[j] += uint32(v)
				r.low[j] = min(r.low[j], v)
				r.high[j] = max(r.high[j], v)
			}
			rows[total] = x
			total++
		}
	}
	for j, sum := range sums {
		r.center[j] = byte((sum + uint32(total/2)) / uint32(total))
	}
	if method == EdgeIncremental {
		var dist [edgePerOrigin * edgeOrigins]uint32
		for i := 0; i < total; i++ {
			dist[i] = edgeDistance(&rows[i], &r.center)
		}
		slices.Sort(dist[:total])
		// Trim the most distant member(s). A single bad label cannot set
		// the radius. A heterogeneous bucket remains narrow or abstains.
		r.radius = min(edgeRadiusLimit, dist[(total-1)*9/10]+uint32(len(r.center)))
	} else {
		r.radius = edgeRadiusLimit
	}
	return r, true
}

func (r *edgeRule) matches(x *edgeVector) bool {
	for j, v := range x {
		if v < r.low[j] || v > r.high[j] {
			return false
		}
	}
	return edgeDistance(x, &r.center) <= r.radius
}

type edgeModel struct {
	domain   edgeID
	method   EdgeMethod
	version  uint64
	until    int64
	rules    map[edgeIndex]edgeRule
	epoch    *atomic.Uint64
	revision uint64
}

func (m *edgeModel) revoked() bool {
	return m.epoch != nil && m.revision != m.epoch.Load()
}
func (m *edgeModel) validAt(now int64) bool {
	return m != nil && now < m.until && !m.revoked()
}
func (m *edgeModel) accept(p *edgePoint) bool {
	rule, ok := m.rules[edgeIndex{p.field, p.branch}]
	return ok && rule.matches(&p.x)
}

// EdgeCandidate is for offline prediction and validation only. Its
// training ledger is detached so feedback can continue in another window.
type EdgeCandidate struct {
	edge            *HTTPEdge
	model           *edgeModel
	limits          EdgeLimits
	groups, samples map[edgeID]struct{}
}

var ErrEdgeVersion = errors.New("secvec: invalid, expired or superseded edge version")

// Train freezes a deterministic bounded model. An empty candidate is a
// legitimate cold-start measurement. It cannot be approved.
func (l *EdgeLearner) Train(method EdgeMethod, version uint64, expires time.Time) (*EdgeCandidate, error) {
	if l == nil || l.edge == nil || version == 0 || version >= ^uint64(0)-1 || expires.Unix() <= time.Now().Unix() || method != EdgeProfile && method != EdgeIncremental {
		return nil, ErrEdgeVersion
	}
	if l.blocked {
		return nil, ErrEdgeVeto
	}
	m := &edgeModel{domain: l.edge.domain, method: method, version: version, until: expires.Unix(), rules: make(map[edgeIndex]edgeRule), epoch: l.revision, revision: l.revision.Load()}
	for key, b := range l.buckets {
		if l.veto[key.field] {
			continue
		}
		if r, ok := b.freeze(method); ok {
			m.rules[key] = r
		}
	}
	return &EdgeCandidate{edge: l.edge, model: m, limits: l.limits, groups: maps.Clone(l.ledger.groups), samples: maps.Clone(l.ledger.samples)}, nil
}

func (c *EdgeCandidate) Rules() int { return len(c.model.rules) }

// WouldResolve evaluates detached observations only. It does not grant
// permission to serve, change the observation, or re-run feature extraction.
func (c *EdgeCandidate) WouldResolve(o EdgeObservation) bool {
	return c != nil && c.model != nil && o.domain == c.model.domain && o.Eligible() && !o.incomplete &&
		!o.alert && o.review && !o.policy && c.model.validAt(time.Now().Unix()) && c.model.accept(&o.fields[o.eligible-1])
}
