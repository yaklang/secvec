//go:build minirehs_regions

package secvec

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"sync/atomic"
	"time"

	"github.com/yaklang/minirehs/ragel"
)

// HTTPEdge is a single virtual service. The host supplies the identity and
// a random persistent 32-byte secret. Neither is taken from a request.
// Detection is concurrent with publication. Use a separate workspace for
// each worker. Never copy an edge or share its secret with an untrusted
// training or input source.
type HTTPEdge struct {
	detector             *HTTPDetector
	cfg                  HTTPMultiConfig
	model                *contentModel
	contentShapes        ContentShape
	domain               edgeID
	indexKey, storageKey [32]byte
	state                atomic.Pointer[edgeState]
}

type edgeID [16]byte

// Do not print service keys in routine diagnostics.
func (*HTTPEdge) String() string   { return "secvec.HTTPEdge" }
func (*HTTPEdge) GoString() string { return "secvec.HTTPEdge" }

// NewHTTPEdge binds observations and persisted state to a service, scanner
// schema, embedded models and finite ranking/coverage configuration. Start
// with DefaultHTTPScreenConfig. No adaptation is active at construction.
func NewHTTPEdge(tenant string, secret [32]byte, cfg HTTPMultiConfig) (*HTTPEdge, error) {
	return NewHTTPEdgeWithContent(tenant, secret, cfg, DefaultContentRevision)
}

// NewHTTPEdgeWithContent pins the classifier for this edge. Use ContentV1
// for state created with the original classifier. Changing weights requires
// fresh observations, independent validation, and a new release.
func NewHTTPEdgeWithContent(tenant string, secret [32]byte, cfg HTTPMultiConfig, revision ContentRevision) (*HTTPEdge, error) {
	if len(tenant) == 0 || len(tenant) > 1024 || secret == [32]byte{} {
		return nil, errors.New("secvec: tenant and random edge secret required")
	}
	rank, err := DefaultHTTPRegionRanker()
	if err != nil {
		return nil, err
	}
	var top ragel.RegionTopK
	if cfg.Ranker != rank || cfg.DisableWindows || cfg.Limits.MaxRegions <= 0 || cfg.Limits.MaxBytes <= 0 ||
		cfg.MaxDecodeBytes < 0 || cfg.MaxDecodeBytes > math.MaxInt/2 || cfg.Selection.MaxK <= 0 || cfg.Selection.MaxK > 256 || top.Reset(cfg.Selection) != nil {
		return nil, errors.New("secvec: edge needs finite byte, region and K (1..256) budgets and the built-in HTTP ranker and windows")
	}
	cfg.DisableSparseActive = true
	detector, err := DefaultHTTPDetector()
	if err != nil {
		return nil, err
	}
	model, weights, err := revision.load()
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, secret[:])
	mac.Write([]byte("secvec/http-edge/v1"))
	for _, p := range [][]byte{embeddedHTTPRank, embeddedHTTPMulti, embeddedHTTPValue, embeddedHTTPReview, weights} {
		digest := sha256.Sum256(p)
		mac.Write(digest[:])
	}
	var params []byte
	for _, n := range []int{cfg.Limits.MaxRegions, cfg.Limits.MaxBytes, cfg.MaxDecodeBytes, cfg.Selection.MinK, cfg.Selection.MaxK} {
		params = binary.LittleEndian.AppendUint64(params, uint64(n))
	}
	params = binary.LittleEndian.AppendUint32(params, math.Float32bits(cfg.Selection.ExpandAt))
	params = binary.LittleEndian.AppendUint32(params, math.Float32bits(httpBit(cfg.ContentDecoded)))
	mac.Write(params)
	// The original domain includes exactly the shapes through ShapeForm.
	// New classifiers bind the branch-key schema as well as their weights.
	shapes := 2*ShapeForm - 1
	if revision != ContentV1 {
		shapes = 2*ShapeExportedProperties - 1
		mac.Write(binary.LittleEndian.AppendUint32(nil, uint32(shapes)))
	}
	mac.Write([]byte(tenant))
	root := mac.Sum(nil)
	derive := func(name string) [32]byte {
		h := hmac.New(sha256.New, root)
		h.Write([]byte(name))
		return [32]byte(h.Sum(nil))
	}
	e := &HTTPEdge{cfg: cfg, detector: detector, model: model, contentShapes: shapes, indexKey: derive("index"), storageKey: derive("storage")}
	tag := derive("domain")
	e.domain = edgeID(tag[:16])
	e.state.Store(&edgeState{})
	return e, nil
}

// HTTPEdgeResult always exposes the complete unmodified detector result.
// Resolved affects only a pending review. ShadowResolved is advisory.
// Like HTTPDetection, Base borrows the request and worker. Discard the
// whole result on error.
type HTTPEdgeResult struct {
	// Sampled are additional non-scoring fields collected only by
	// CaptureInto with SetEdgeSampleLimit. They borrow the worker.
	Sampled                  []HTTPRegion
	Base                     HTTPDetection
	Version, ShadowVersion   uint64
	Resolved, ShadowResolved bool
}

// Review reports whether the serving decision still needs review. Check
// Base.Alert and Base.Incomplete independently, even in shadow mode.
func (r *HTTPEdgeResult) Review() bool { return r.Base.Review && !r.Resolved }

// EdgeObservation is a detached, immutable record of retained fields. It
// contains quantized measurements and opaque identifiers, no request data.
// Treat even these measurements as private. They never imply trust.
type EdgeObservation struct {
	domain, route, sample             edgeID
	fields                            []edgePoint
	eligible                          int // one-based offset within fields
	incomplete, alert, review, policy bool
}

func (o EdgeObservation) Fields() int      { return len(o.fields) }
func (o EdgeObservation) Incomplete() bool { return o.incomplete }
func (o EdgeObservation) Eligible() bool   { return o.eligible > 0 }

// SameEligibleFeatures compares the quantized eligible fields without
// returning their values, field identifiers or samples. It is defined
// only within the same edge domain. A missing field never compares equal.
func (o EdgeObservation) SameEligibleFeatures(other EdgeObservation) bool {
	return o.Eligible() && other.Eligible() && o.domain == other.domain && o.fields[o.eligible-1].x == other.fields[other.eligible-1].x
}

// EffectiveConfig returns a copy of the configured screening policy,
// including the edge's selection constraints. The ranker is the shared
// immutable default required at construction.
func (e *HTTPEdge) EffectiveConfig() HTTPMultiConfig { return e.cfg }

// DetectInto performs one detection. It does not collect training data or
// update statistics. Only potentially eligible weak cues need a content
// projection when an active or shadow model exists.
func (e *HTTPEdge) DetectInto(raw []byte, profile *HTTPProfile, w *HTTPRegionWorkspace) (HTTPEdgeResult, error) {
	return e.detect(raw, profile, w, nil)
}

// CaptureInto adds compact statistics for K and optional sampled fields in the
// same scan. Call this instead of DetectInto on a sample of traffic, or on
// trusted offline inputs. The observation remains valid after worker reuse.
func (e *HTTPEdge) CaptureInto(raw []byte, profile *HTTPProfile, w *HTTPRegionWorkspace) (r HTTPEdgeResult, o EdgeObservation, err error) {
	r, err = e.detect(raw, profile, w, &o)
	return
}

func (e *HTTPEdge) detect(raw []byte, profile *HTTPProfile, w *HTTPRegionWorkspace, o *EdgeObservation) (out HTTPEdgeResult, err error) {
	if e == nil || e.detector == nil || w == nil {
		return out, errors.New("secvec: initialized HTTP edge and worker required")
	}
	state := e.state.Load()
	mode := w.content.mode
	if o != nil {
		w.sampling.active = w.sampling.limit
		w.sampling.slots = w.sampling.slots[:0]
	}
	if o != nil && mode == ContentOff {
		w.content.mode = ContentCompact
	}
	w.values.edge = w.content.mode == ContentOff && (state.live != nil || state.shadow != nil)
	w.frame.endpoint = w.frame.endpoint[:0]
	out.Base, err = e.detector.DetectInto(raw, e.cfg, profile, w)
	w.values.edge = false
	w.sampling.active = 0
	if err != nil {
		w.content.mode = mode
		return out, err
	}
	r := &out.Base
	// Never infer permission from a type, a model score or the visible K
	// alone. Pending is produced only after the all-N veto and MayPass.
	var point edgePoint
	ready := false
	if o != nil {
		out.Sampled = w.sampling.out
		*o = EdgeObservation{domain: e.domain, incomplete: r.Incomplete, alert: r.Alert, review: r.Review, policy: r.PolicyViolation != 0}
		e.captureFields(o, r, w)
		if o.Eligible() {
			point = o.fields[o.eligible-1]
			ready = true
		}
		w.content.mode = mode
	} else if r.Outcome == HTTPReviewPending && (state.live != nil || state.shadow != nil) {
		if i, kind := edgeGate(r, w); kind != 0 {
			if route, ok := e.route(w); ok {
				point, ready = e.point(w, route, i, kind)
			}
		}
	}
	if state.live == nil && state.shadow == nil {
		return out, nil
	}
	now := time.Now().Unix()
	if v := state.live; v.validAt(now) {
		out.Version = v.version
		out.Resolved = ready && v.accept(&point)
	}
	if s := state.shadow; s != nil && s.model.validAt(now) {
		out.ShadowVersion = s.model.version
		out.ShadowResolved = ready && s.model.accept(&point)
		s.seen.Add(1)
		if out.ShadowResolved {
			s.hits.Add(1)
		}
	}
	return out, nil
}

// Never train away links or navigation, credentials, new control or
// execution syntax, duplicate values, multiple cues or coverage gaps.
// ReviewCandidatesInto also enforces the veto of every non-retained cue.
func edgeGate(r *HTTPDetection, w *HTTPRegionWorkspace) (int, byte) {
	if r.Outcome != HTTPReviewPending || !r.Review || r.Alert || r.Incomplete || r.Signals != 0 || r.PolicyViolation != 0 ||
		r.Evidence.Kind != 0 || r.ReviewFields != 1 || len(w.review) != 1 || !w.review[0].MayPass || w.review[0].MayAlert ||
		r.Regions.CoverageIssues() != 0 || r.Regions.MaxDeselected >= minHTTPValueRank {
		return 0, 0
	}
	a := &w.review[0]
	f := &r.Regions.Fields[a.Field]
	v := &a.Vector
	role := f.Vector.Role()
	if f.Identifier || role != HTTPRoleDocument && role != HTTPRoleText && role != HTTPRoleMetadata ||
		f.Vector[DimHTTPParamRepeated] != 0 || f.Vector[DimHTTPParamBoundaryIssue] != 0 || f.Vector[DimHTTPParamPeerRisk] >= minHTTPValueRisk ||
		v[DimValueBase64Decoded] != 0 || v[DimValueNewOperators] != 0 || v[DimValueNewPath] != 0 ||
		v[DimValueNewBrackets] != 0 || v[DimValueResidual] != 0 || v[DimValueDollar] != 0 || v[DimValuePipe] != 0 ||
		v[DimValueBackslash] != 0 || v[DimValueAt] != 0 || v[DimValueUnicode] != 0 || v[DimValueHexEscapes] != 0 {
		return 0, 0
	}
	m := &w.views.fields[f.Index]
	if m.component != httpValueOnly || m.filename || m.overflow || m.identifier || m.broken || m.truncated || m.conflict || m.layers > 1 {
		return 0, 0
	}
	const event = 1 << (DimPrimXSSEventProto - 24)
	const packed = 1 << (Dim2xEvasionPackerObfusc - 24)
	// Entity-rich metadata and a simple unquoted label are the only
	// supported classes. A real packer chain is a veto in reviewMayPass.
	switch {
	case v[Dim2xEvasionPackerObfusc] == .92 && v[DimValueHTMLEntities] > 0 && singleFamily(v[:], packed):
		return a.Field, 1
	case v[DimPrimXSSEventProto] >= minHTTPValueRisk && singleFamily(v[:], event) && v[DimValueQuotes] == 0 &&
		v[DimValueGrouping] == 0 && v[DimValueBraces] == 0 && v[DimValueDecoded] == 0 && v[DimValueSlash] == 0 && v[DimValueColon] == 0:
		return a.Field, 2
	}
	return 0, 0
}
