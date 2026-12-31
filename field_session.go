package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

// FieldState distinguishes coverage of a projection from a verdict.
type FieldState uint8

const (
	FieldUnsubscribed FieldState = iota
	FieldEmpty
	FieldIncomplete
	FieldPartial
	FieldReady
	FieldConstant
)

// FieldResult is a detached physical occurrence, including fields with
// no usable model input. Facts.Role is the shared projection role; Role
// is the original production in plans. Ranges are absolute, half-open.
// For discontinuous fields RawStart..RawEnd denotes an envelope.
// View identifies the selected spelling. A failed transform can still
// have independently measured raw coordinates in Projection.
type FieldResult struct {
	Signals FieldSignals
	// Spelling describes the action input. Its coordinates may be local
	// to a bounded syntax view. Facts always describes the source field.
	Spelling   ragel.ActionSpelling
	Records    ragel.RecordStats
	TextWork   ragel.GrammarStats
	wide       projector.Wide
	wideStatus ragel.GrammarStatus
	// KeyStart and KeyEnd refer to the owning physical key of a scoped
	// value. KeyEnd is zero if there is no key interval.
	KeyStart, KeyEnd      int
	Identity              ragel.FlowIdentity
	Role                  ragel.Role
	Facts                 ragel.FieldFacts
	View                  ragel.GrammarView
	Projection            projector.Projection
	State                 FieldState
	Item                  ragel.ListEvent
	HasItem               bool
	KeyForms, MemberForms ragel.ListFormEvidence
	Shared                bool
	SharedPrefix          int
	Exact                 uint16
	constant              int
	// Only the dissection binding can prove an independent, full raw column.
	// This never authorizes a partial field for ranking.
	physicalColumn bool
}

// Vector64 returns the core payload coordinates. The low coordinates
// depend on sub-primitives and document suppression, so an unfinished
// projection cannot be used as a 64-dimensional model input.
func (r *FieldResult) Vector64() (PVec, bool) {
	v, ready := r.Vector()
	if !ready {
		return PVec{}, false
	}
	return v.ToPVec(), true
}

var zeroVec2x PVec2x

// Vector returns the complete numerical prefix for this one field.
// Context dimensions belong to the enclosing message. Missing or
// incomplete observations do not produce a model-ready zero vector.
func (r *FieldResult) Vector() (PVec2x, bool) {
	if v, ok := r.vectorPtr(); ok {
		return *v, true
	}
	return PVec2x{}, false
}

// vectorPtr returns a read-only pointer to the complete 128d vector without
// copying 512 bytes. The pointer is valid only during the current field callback.
func (r *FieldResult) vectorPtr() (*PVec2x, bool) {
	if r != nil {
		switch r.State {
		case FieldReady:
			if r.Projection.Complete() {
				return (*PVec2x)(&r.Projection.Vector), true
			}
		case FieldConstant:
			if e, ok := r.boundLiteral(r.Facts.Raw.Bytes); ok {
				return &e.prefix, true
			}
		}
	}
	return &zeroVec2x, false
}

// FieldCoverage counts observed fields separately from submitted rows.
// Partial is a subset of Projected. Flow.Dropped and Machine.Dropped
// account for field and event capacity separately (Machine.GrammarStats
// owns the dropped event count). A raw byte and an alias are charged once.
type FieldCoverage struct {
	Extent                                                 ragel.ExtentFacts
	Fields, Views, Projected, Shared, Partial, Unavailable int
	WireBytes                                              int
	Done                                                   bool
	Status                                                 ragel.GrammarStatus
	Flow                                                   ragel.FlowStats
	Machine                                                ragel.GrammarStats
}

// Incomplete describes projection coverage, not an HTTP review or block.
// Metadata with no vector is counted as unavailable.
func (c FieldCoverage) Incomplete() bool {
	return !c.Done || c.Status != 0 || c.Unavailable != 0 || c.Partial != 0 || c.Projected == 0 || c.Flow.Dropped != 0 || c.Machine.Dropped != 0
}

// FieldSession accepts plans.FlowPayload, FlowQuery, FlowCookie, FlowForm,
// FlowRequest or FlowResponse. The zero value is ready for Reset. Each
// concurrent producer needs its own session. Do not copy it after Reset.
type FieldSession struct {
	intervals *payloadIntervals
	session   fieldSession
	owned     *payloadCapture
}

// Reset starts an independent message. emit runs synchronously on every
// committed field. It may retain the result but cannot reenter Feed.
func (s *FieldSession) Reset(kind ragel.FlowKind, base int, emit func(FieldResult)) error {
	return s.session.begin(kind, base, nil, emit)
}

// ResetPayloadFacts subscribes to the detailed measurements of the
// source spelling in the same stream as the selected model observations.
// The ordinary Reset path does not build detailed measurements.
func (s *FieldSession) ResetPayloadFacts(base int, emit func(FieldResult)) error {
	if err := s.session.bind(compiledObservationPlan, plans.FlowPayload, base, nil, emit); err != nil {
		return err
	}
	s.retainObservations()
	return nil
}

// Feed consumes a prefix and does not borrow input after returning.
// Stop at Coverage().Done. A following message requires a fresh Reset.
func (s *FieldSession) Feed(data []byte, final bool) (int, error) { return s.session.feed(data, final) }

// ObserveGrammar subscribes to the existing lexer before the first byte.
func (s *FieldSession) ObserveGrammar(observer func(ragel.GrammarEvent)) error {
	return s.session.cursor.ObserveGrammar(observer)
}

func (s *FieldSession) Coverage() FieldCoverage {
	x := &s.session
	c := x.coverage()
	f := x.cursor.Stats()
	return FieldCoverage{Extent: x.cursor.Extent(), Fields: c.fields, Views: c.views, Projected: c.projected, Shared: c.shared,
		Partial: c.partial, Unavailable: c.unavailable, Status: c.status, Done: x.cursor.Done(), WireBytes: f.WireBytes,
		Flow: f, Machine: x.cursor.Work().GrammarStats}
}

// FieldSyntax contains only local productions. An absent structure on
// a truncated view is unknown. Consult Status and Expression.State.
// To collect individual spans subscribe with ObserveGrammar before Feed.
type FieldSyntax struct {
	vecplan.Evidence
	Expression    ragel.ExpressionFacts
	Atoms, Groups int
	Transform     ragel.GrammarStatus
}

// Syntax does not run a parser. A requested view must actually have been
// subscribed. Spelling aliases resolve to the same committed facts.
func (r *FieldResult) Syntax(view ragel.GrammarView) (FieldSyntax, bool) {
	if r == nil || r.Facts.Active&ragel.ProjectIslands == 0 {
		return FieldSyntax{}, false
	}
	v := &r.Facts.Raw
	if view != ragel.RawView {
		v = &r.Facts.Derived
	}
	if v.View != view {
		return FieldSyntax{}, false
	}
	return FieldSyntax{Evidence: vecplan.Project(*v), Expression: v.Expr, Atoms: v.Atoms, Groups: v.Groups, Transform: v.Transform}, true
}

// TransportComplete reports a successful end of input without framing or
// coverage errors. It makes no promise about model feature availability.
func (c FieldCoverage) TransportComplete() bool {
	return c.Done && c.Status == 0 && c.Flow.Dropped == 0 && c.Machine.Dropped == 0 && c.Flow.UnboundBytes == 0
}

// WideSketch returns the independent multi-scale block. It can be
// inspected even when other coordinates are still unavailable.
func (r *FieldResult) WideSketch() ([64]float32, bool) {
	if r == nil || !r.wide.Available || r.wideStatus != 0 {
		return [64]float32{}, false
	}
	return r.wide.Vector, true
}

// Vector4x uses the separately bounded position index. A full grammar
// subscription can exhaust its budget (reported by WideStatus) while
// all three sampling windows remain available. Both model projections
// are complete. A standalone payload carries no transport observations.
func (r *FieldResult) Vector4x() (PVec4x, bool) {
	if r == nil || !r.wide.Available {
		return PVec4x{}, false
	}
	prefix, ok := r.Vector()
	if !ok {
		return PVec4x{}, false
	}
	var dst PVec4x
	copy(dst[:], prefix[:])
	copy(dst[Dim4xWideSketchStart:], r.wide.Vector[:])
	return dst, true
}

// WideStatus reports a subscribed but exhausted projection independently
// from a field which never requested this block.
func (r *FieldResult) WideStatus() (ragel.GrammarStatus, bool) {
	if r == nil {
		return 0, false
	}
	return r.wideStatus | r.wide.Status, r.wide.Available || r.wide.Status != 0 || r.wideStatus != 0
}

// A dictionary number belongs to this committed spelling only. Never
// attach a literal column to an envelope, sample or alternate extent.
func (r *FieldResult) boundLiteral(width int) (*httpConstHeaderEntry, bool) {
	if r == nil || r.State != FieldConstant || r.Identity.Discontinuous || width <= 0 {
		return nil, false
	}
	f := &r.Facts
	if f.Status != 0 || f.Raw.Status != 0 || f.Raw.Bytes != width || f.RawEnd-f.RawStart != width {
		return nil, false
	}
	return protocolEntry(r.constant)
}

// FeedIsolated accepts an entire chunk of a single captured message. The
// returned count excludes surplus after a self-delimiting frame. All input
// is submitted, including surplus, and must not be resubmitted. Use Feed
// instead for a stream of pipelined messages.
func (s *FieldSession) FeedIsolated(data []byte, final bool) (int, error) {
	return s.session.cursor.FeedIsolated(data, final)
}

// Remainder returns the already committed surplus and prefix proof.
func (s *FieldSession) Remainder() ragel.RemainderFacts { return s.session.cursor.Remainder() }
