//go:build minirehs_regions

package secvec

import (
	"errors"
	"sync/atomic"
	"time"
)

// EdgeValidation is a single-owner stream. A rejected record invalidates
// this run so an overlap, bad label, overflow or attack cannot be silently
// dropped to make the remaining validation look successful.
type EdgeValidation struct {
	candidate *EdgeCandidate
	ledger    edgeLedger
	hits      map[edgeIndex]int
	attacks   int
	failure   error
	sealed    bool
}

func (c *EdgeCandidate) NewValidation() *EdgeValidation {
	return &EdgeValidation{candidate: c, ledger: newEdgeLedger(), hits: make(map[edgeIndex]int)}
}

var ErrEdgeValidation = errors.New("secvec: independent edge validation required")

// Validate admits only independent examples. A false return with a nil
// error means the candidate made no change. Supply held-out benign cases
// AND representative attack controls. Fix splits before inspecting results.
func (v *EdgeValidation) Validate(o EdgeObservation, f EdgeFeedback) (changed bool, err error) {
	if v == nil || v.sealed || v.candidate == nil || v.candidate.model == nil {
		return false, ErrEdgeValidation
	}
	if v.failure != nil {
		return false, v.failure
	}
	defer func() {
		if err != nil {
			v.failure = err
		}
	}()
	c := v.candidate
	if err = c.edge.check(o); err != nil {
		return false, err
	}
	source, group, err := c.edge.identities(f)
	if err != nil {
		return false, err
	}
	if _, ok := c.groups[group]; ok {
		return false, ErrEdgeDuplicate
	}
	if _, ok := c.samples[o.sample]; ok {
		return false, ErrEdgeDuplicate
	}
	if err = v.ledger.add(source, group, o.sample, c.limits); err != nil {
		return false, err
	}
	changed = c.WouldResolve(o)
	if f.Label == EdgeAttack {
		if changed {
			return true, ErrEdgeVeto
		}
		v.attacks++
	} else if changed {
		p := &o.fields[o.eligible-1]
		v.hits[edgeIndex{p.field, p.branch}]++
	}
	return changed, nil
}

// EdgeApproval is an opaque capability for staging only. A zero value
// cannot authorize a release.
type EdgeApproval struct{ model *edgeModel }

// Version identifies the candidate approved for staging. Zero means
// there is no model, including for an uninitialized approval.
func (a *EdgeApproval) Version() uint64 {
	if a == nil || a.model == nil {
		return 0
	}
	return a.model.version
}

// Approve requires two distinct, disjoint benign improvements per rule,
// at least one attack control and zero regressions. These are minimum
// integrity checks. The host decides if the set is representative.
func (v *EdgeValidation) Approve() (*EdgeApproval, error) {
	if v == nil || v.sealed || v.candidate == nil || v.candidate.model == nil {
		return nil, ErrEdgeValidation
	}
	if v.failure != nil {
		return nil, v.failure
	}
	m := v.candidate.model
	if !m.validAt(time.Now().Unix()) {
		return nil, ErrEdgeVersion
	}
	if len(m.rules) == 0 || v.attacks == 0 || len(v.hits) != len(m.rules) {
		return nil, ErrEdgeValidation
	}
	for _, count := range v.hits {
		if count < 2 {
			return nil, ErrEdgeValidation
		}
	}
	v.sealed = true
	return &EdgeApproval{m}, nil
}

type edgeShadow struct {
	model      *edgeModel
	seen, hits atomic.Uint64
}

type edgeState struct {
	live, previous *edgeModel
	shadow         *edgeShadow
	floor          uint64
}

// EdgeStatus reports usable versions and the monotone consumed version
// floor. A zero live version uses the base detector. Counts may be
// approximate while shadow inference is in flight.
type EdgeStatus struct {
	Live, Shadow, Previous, HighWater, ShadowSeen, ShadowResolved uint64
}

func (e *HTTPEdge) Status() (out EdgeStatus) {
	s := e.state.Load()
	now := time.Now().Unix()
	out.HighWater = s.floor
	if s.live.validAt(now) {
		out.Live = s.live.version
	}
	if s.previous.validAt(now) {
		out.Previous = s.previous.version
	}
	if v := s.shadow; v != nil && v.model.validAt(now) {
		out.Shadow = v.model.version
		out.ShadowResolved = v.hits.Load()
		out.ShadowSeen = v.seen.Load()
	}
	return
}

// Stage atomically starts a fresh shadow run. It never changes the
// serving decision. Even cancelled or rolled-back versions are consumed.
func (e *HTTPEdge) Stage(a *EdgeApproval) error {
	if e == nil || e.detector == nil || a == nil || a.model == nil || a.model.domain != e.domain {
		return ErrEdgeMismatch
	}
	old := e.state.Load()
	if !a.model.validAt(time.Now().Unix()) || a.model.version <= old.floor {
		return ErrEdgeVersion
	}
	next := *old
	next.floor = a.model.version
	next.shadow = &edgeShadow{model: a.model}
	if !e.state.CompareAndSwap(old, &next) {
		return ErrEdgeVersion
	}
	return nil
}

// Promote is a manual release after inspecting shadow results. A model
// cannot promote itself. A shadow that has never matched must stay put.
func (e *HTTPEdge) Promote(version uint64) error {
	old := e.state.Load()
	s := old.shadow
	if s == nil || s.model.version != version || !s.model.validAt(time.Now().Unix()) {
		return ErrEdgeVersion
	}
	if s.hits.Load() == 0 {
		return ErrEdgeValidation
	}
	next := &edgeState{live: s.model, previous: old.live, floor: old.floor}
	if !e.state.CompareAndSwap(old, next) {
		return ErrEdgeVersion
	}
	return nil
}

// Rollback cancels a shadow or reverts the named live version to its
// predecessor (base detector if unavailable). It cannot redo a rollback.
// A concurrent newer release is never overwritten.
func (e *HTTPEdge) Rollback(version uint64) error {
	old := e.state.Load()
	next := *old
	switch {
	case old.shadow != nil && version == old.shadow.model.version:
		next.shadow = nil
	case old.live != nil && version == old.live.version:
		next.live, next.previous, next.shadow = old.previous, nil, nil
		// Consume a fresh floor for the rollback. An older on-disk
		// release with the same original version must not reappear.
		next.floor++
		if !next.live.validAt(time.Now().Unix()) {
			next.live = nil
		}
	default:
		return ErrEdgeVersion
	}
	if !e.state.CompareAndSwap(old, &next) {
		return ErrEdgeVersion
	}
	return nil
}
