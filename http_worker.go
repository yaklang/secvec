//go:build minirehs_regions

package secvec

import (
	"context"
	"crypto/sha256"
	"errors"
	"math"
	"sync/atomic"

	"github.com/yaklang/minirehs/ragel"
)

// EmbeddedHTTPModelHashes returns the SHA-256 digests of the exact model
// assets used by the default inline detector. Call at setup, not per request.
// External models and service policy require their own manifest entries.
func EmbeddedHTTPModelHashes() (ranker, request, value, review [32]byte) {
	return sha256.Sum256(embeddedHTTPRank), sha256.Sum256(embeddedHTTPMulti),
		sha256.Sum256(embeddedHTTPValue), sha256.Sum256(embeddedHTTPReview)
}

// HTTPRepresentation is a trusted integration choice, never a request header.
// Each call supplies precisely one message. No mode accepts native HTTP/2
// frames, HTTP/3 streams or a connection containing several requests.
type HTTPRepresentation uint8

const (
	// HTTPWire1 requires an HTTP/1 request with wire framing. An adapter
	// must still delimit one message and certify capture independently.
	HTTPWire1 HTTPRepresentation = iota
	// HTTPRecord1 accepts an independently delimited HTTP/1 representation.
	HTTPRecord1
	// HTTPConverted2 and HTTPConverted3 require a trusted upstream to validate
	// the source stream, map pseudo-headers into an HTTP/1 request, preserve
	// regular field order and duplicates, and supply the entire entity.
	HTTPConverted2
	HTTPConverted3
)

// HTTPWorkerConfig fixes the detector, integration contract and resource
// limits for one service. Version is a nonzero identifier from the caller's
// verified manifest. Treat models, ranker and frozen profile as immutable.
// ContentDecoded is valid only for a trusted record or conversion. Any
// remaining transfer framing and declared length must match supplied bytes.
type HTTPWorkerConfig struct {
	Version         uint64
	Detector        *HTTPDetector
	Profile         *HTTPProfile
	Multi           HTTPMultiConfig
	Representation  HTTPRepresentation
	Framing         HTTPFramingOptions
	Budget          HTTPByteBudget
	HeaderCache     int
	MaxRequestBytes int
	// Drop retained storage after exceeding either high-water mark.
	// Count both the input and decoded size. Zero disables that mark.
	RecycleBytes, RecycleFields int
}

// ReconstructedHTTPConfig prepares a bounded screen for a trusted record
// export. The caller must confirm the framing contract. The default wire
// detector never guesses that a proxy removed a coding or a MIME envelope.
// This preset accepts exported Latin-1 binary data, extracted protobuf
// parts, plaintext behind stale coding headers, and extended JSON records.
// Disable any extensions not supported by the source before creating a plan.
// Use NewHTTPPlanWithBulkLimit to bound concurrent use of the large-body
// reserve. The transport and per-record scalar limits remain 128 KiB.
func ReconstructedHTTPConfig(version uint64, maxRequestBytes int) (HTTPWorkerConfig, error) {
	if version == 0 || maxRequestBytes <= 0 {
		return HTTPWorkerConfig{}, errors.New("secvec: record screening requires a version and a request size limit")
	}
	d, err := DefaultHTTPDetector()
	if err != nil {
		return HTTPWorkerConfig{}, err
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		return HTTPWorkerConfig{}, err
	}
	const bulk = 2 << 20
	cfg.Limits.MaxBytes, cfg.MaxDecodeBytes = bulk, bulk
	cfg.Limits.MaxRegions = 16384
	cfg.Selection.MaxK = 256
	return HTTPWorkerConfig{
		Version: version, Detector: d, Representation: HTTPRecord1, Multi: cfg,
		Framing: HTTPFramingOptions{
			RestoreLatin1Binary: true, ProtobufPart: true, RecoverPlaintextCoding: true,
			JSONContainers: true, Base64JSON: true, JSONSingleQuotes: true, JSONBareKeys: true,
		},
		Budget:          HTTPByteBudget{StandardBytes: defaultHTTPScreenDecodeBytes, RecordReserve: true},
		MaxRequestBytes: maxRequestBytes,
	}, nil
}

// HTTPPlan is immutable. It may be shared by many workers. Select one
// pointer at each request boundary, e.g. from an atomic.Pointer[HTTPPlan].
// Rollback selects the previous pointer. A plan switch drops all worker
// scratch and cache entries before the next detector runs.
type HTTPPlan struct {
	config    HTTPWorkerConfig
	bulkSlots chan struct{}
}

// Version identifies the validated configuration of this immutable plan.
// An absent or uninitialized plan has version zero.
func (p *HTTPPlan) Version() uint64 {
	if p == nil {
		return 0
	}
	return p.config.Version
}

// NewHTTPPlan validates limits before publishing a plan. Input length,
// field count, aggregate payload, decoder and Top-K all require finite
// positive caps, even where an unbounded value is valid for offline APIs.
func NewHTTPPlan(c HTTPWorkerConfig) (*HTTPPlan, error) {
	d := c.Detector
	if d == nil || d.filter == nil || d.filter.request.forest == nil || d.filter.high.forest == nil || d.low.forest == nil || d.high.forest == nil {
		return nil, errors.New("secvec: initialized HTTP detector required")
	}
	m := c.Multi
	if c.Version == 0 || c.MaxRequestBytes <= 0 || m.Limits.MaxRegions <= 0 || m.Limits.MaxBytes <= 0 ||
		m.MaxDecodeBytes <= 0 || m.MaxDecodeBytes > math.MaxInt/2 || m.Selection.MaxK <= 0 ||
		c.HeaderCache < 0 || c.HeaderCache > 4096 || c.RecycleBytes < 0 || c.RecycleFields < 0 {
		return nil, errors.New("secvec: HTTP plan requires a version and bounded request, scan and worker settings")
	}
	if c.Representation > HTTPConverted3 || c.Representation == HTTPWire1 && m.ContentDecoded {
		return nil, errors.New("secvec: incompatible HTTP input representation")
	}
	if c.Representation == HTTPWire1 {
		c.Framing.WireMessage = true
	}
	if (c.Framing.RestoreLatin1Binary || c.Framing.ProtobufPart) &&
		(c.Framing.WireMessage || c.Representation != HTTPRecord1) {
		return nil, errors.New("secvec: binary export recovery requires record framing")
	}
	var top ragel.RegionTopK
	if err := top.Reset(m.Selection); err != nil {
		return nil, err
	}
	var w HTTPRegionWorkspace
	if err := w.SetByteBudget(c.Budget); err != nil {
		return nil, err
	}
	return &HTTPPlan{config: c}, nil
}

// NewHTTPPlanWithBulkLimit bounds concurrent use of the byte reserve across
// workers sharing this plan. Set Budget.StandardBytes below both byte limits
// in Multi. Keep maxConcurrent below the number of workers to leave capacity
// for ordinary scans. The limit is per plan, including during plan rotation.
//
// Only an eligible body competes for a slot. When all slots are in use the
// same scan continues at StandardBytes, without queuing or rescanning. A
// resulting payload gap carries HTTPBulkBusy as well as HTTPPayloadLimit.
// This bounds concurrent extra work, not retained memory or scan duration.
func NewHTTPPlanWithBulkLimit(c HTTPWorkerConfig, maxConcurrent int) (*HTTPPlan, error) {
	p, err := NewHTTPPlan(c)
	if err != nil {
		return nil, err
	}
	standard := c.Budget.StandardBytes
	if maxConcurrent <= 0 || standard <= 0 || standard >= min(c.Multi.Limits.MaxBytes, c.Multi.MaxDecodeBytes) {
		return nil, errors.New("secvec: bulk scans require a positive concurrency limit and byte reserve")
	}
	p.bulkSlots = make(chan struct{}, maxConcurrent)
	return p, nil
}

var (
	ErrHTTPWorkerBusy   = errors.New("secvec: HTTP worker busy")
	ErrHTTPWorkerClosed = errors.New("secvec: HTTP worker closed")
	ErrHTTPRequestLimit = errors.New("secvec: request exceeds admission limit")
	ErrHTTPWorkerConfig = errors.New("secvec: invalid HTTP worker, plan, capture state or context")
)

// HTTPObservation owns its data. It retains neither slices nor input text.
// Detection and advice remain distinct. Always inspect the returned error.
// A failure before admission has Ran=false. A late cancellation preserves
// actual findings but withholds the disposition.
type HTTPObservation struct {
	Version                      uint64
	Advice                       HTTPShadowDecision
	Stats                        HTTPScanStats
	Kept                         int
	ReviewReasons                HTTPReviewReason
	PolicyViolation              HTTPContextFlags
	Ran, Alert, Review, Recycled bool
}

const (
	workerReady uint32 = iota
	workerInUse
	workerClosed
)

// HTTPWorker serializes access to one reusable scratch without a queue.
// Its zero value is ready. Do not copy it after first use. A concurrent
// caller gets ErrHTTPWorkerBusy immediately. Use one worker per processing
// lane and trust domain. A caller must bound any external waiting queue.
type HTTPWorker struct {
	state     atomic.Uint32
	plan      *HTTPPlan
	workspace HTTPRegionWorkspace
}

// HTTPWorkerRetention summarizes reusable state between inspections.
// No request data, scanner, or reference to the worker is returned.
type HTTPWorkerRetention struct {
	Version                    uint64
	Scanner, HeaderCache       bool
	Lookups, Hits, ReusedBytes uint64
	BorrowedNames              int
}

// Retention reads a snapshot between requests. It occupies the worker
// like Inspect and returns immediately if the worker is busy or closed.
func (w *HTTPWorker) Retention() (HTTPWorkerRetention, error) {
	if w == nil {
		return HTTPWorkerRetention{}, ErrHTTPWorkerConfig
	}
	if !w.state.CompareAndSwap(workerReady, workerInUse) {
		if w.state.Load() == workerClosed {
			return HTTPWorkerRetention{}, ErrHTTPWorkerClosed
		}
		return HTTPWorkerRetention{}, ErrHTTPWorkerBusy
	}
	defer w.state.Store(workerReady)
	s := &w.workspace
	r := HTTPWorkerRetention{Version: w.plan.Version(), Scanner: s.scanner != nil, HeaderCache: s.headers != nil}
	r.Lookups, r.Hits, r.ReusedBytes = s.HeaderCacheStats()
	for i := range s.out {
		if s.out[i].Name != "" {
			r.BorrowedNames++
		}
	}
	return r, nil
}

func (w *HTTPWorker) release() error {
	w.plan = nil
	return w.workspace.Close()
}

// Close is idempotent. If a call is still using the input it returns
// ErrHTTPWorkerBusy. Stop admission and join that caller before retrying.
func (w *HTTPWorker) Close() error {
	if w == nil {
		return nil
	}
	if !w.state.CompareAndSwap(workerReady, workerClosed) {
		if w.state.Load() == workerClosed {
			return nil
		}
		return ErrHTTPWorkerBusy
	}
	return w.release()
}

func (w *HTTPWorker) bind(p *HTTPPlan) error {
	if p == w.plan {
		return nil
	}
	if w.plan != nil {
		if err := w.release(); err != nil {
			return err
		}
	}
	c := &p.config
	w.workspace.SetFramingOptions(c.Framing)
	if err := w.workspace.SetByteBudget(c.Budget); err != nil {
		return err
	}
	if err := w.workspace.SetHeaderCache(c.HeaderCache); err != nil {
		return err
	}
	w.workspace.omitKeySketch = true // Inspect never exposes borrowed vectors.
	w.workspace.bulkSlots = p.bulkSlots
	w.plan = p
	return nil
}

func (o HTTPObservation) stop(err error, status HTTPStatus, why HTTPAbstention) (HTTPObservation, error) {
	o.Advice.Action = HTTPReview
	o.Advice.Status |= HTTPStatusIncomplete | status
	o.Advice.Reasons |= HTTPUnclearCoverage | why
	return o, err
}

// Inspect executes one synchronous shadow scan. No goroutine or timer is
// started. Timeout is checked before admission and when the scan returns.
// A context cannot preempt the scanner. Keep raw immutable until return.
// Use resource limits for the in-flight cost. A timeout, overload, partial
// input or detector error never returns ALLOW or WOULD_BLOCK.
func (w *HTTPWorker) Inspect(ctx context.Context, p *HTTPPlan, raw []byte, opts HTTPShadowOptions) (HTTPObservation, error) {
	return w.inspect(ctx, p, raw, opts, nil)
}

// InspectBusiness adds a detached business observation under the same
// worker admission, cancellation and recycle rules as Inspect. A failed
// inspection never yields a classifiable observation.
func (w *HTTPWorker) InspectBusiness(ctx context.Context, p *HTTPPlan, raw []byte, opts HTTPShadowOptions) (HTTPObservation, HTTPBusinessObservation, error) {
	var b HTTPBusinessObservation
	out, err := w.inspect(ctx, p, raw, opts, &b)
	if err != nil {
		return out, HTTPBusinessObservation{}, err
	}
	return out, b, nil
}

func (w *HTTPWorker) inspect(ctx context.Context, p *HTTPPlan, raw []byte, opts HTTPShadowOptions, business *HTTPBusinessObservation) (HTTPObservation, error) {
	var out HTTPObservation
	if w == nil || ctx == nil || p == nil || p.config.Version == 0 || opts.Input > HTTPInputPartial {
		return out.stop(ErrHTTPWorkerConfig, HTTPStatusConfigurationError, HTTPInvalidConfiguration)
	}
	c := &p.config
	out.Version = c.Version
	if err := ctx.Err(); err != nil {
		return out.stop(err, HTTPStatusBudgetExceeded, 0)
	}
	if len(raw) > c.MaxRequestBytes {
		return out.stop(ErrHTTPRequestLimit, HTTPStatusBudgetExceeded, 0)
	}
	if !w.state.CompareAndSwap(workerReady, workerInUse) {
		if w.state.Load() == workerClosed {
			return out.stop(ErrHTTPWorkerClosed, HTTPStatusConfigurationError, HTTPInvalidConfiguration)
		}
		return out.stop(ErrHTTPWorkerBusy, HTTPStatusBudgetExceeded, 0)
	}
	defer w.state.Store(workerReady)
	if err := w.bind(p); err != nil {
		return out.stop(err, HTTPStatusConfigurationError, HTTPInvalidConfiguration)
	}
	if err := ctx.Err(); err != nil {
		return out.stop(err, HTTPStatusBudgetExceeded, 0)
	}
	var r HTTPDetection
	var err error
	if business == nil {
		r, out.Advice, err = c.Detector.ShadowInto(raw, c.Multi, c.Profile, &w.workspace, opts)
	} else {
		r, out.Advice, *business, err = c.Detector.ShadowBusinessInto(raw, c.Multi, c.Profile, &w.workspace, opts)
	}
	out.Ran = err == nil
	out.Stats = r.Regions.Stats
	out.Kept = len(r.Regions.Fields)
	out.Alert, out.Review = r.Alert, r.Review
	out.ReviewReasons, out.PolicyViolation = r.ReviewReasons(), r.PolicyViolation
	// Direct detector users borrow names until reuse. This API has no
	// borrowers, so avoid pinning a whole request through a small name.
	for i := range r.Regions.Fields {
		r.Regions.Fields[i].Name = ""
	}
	if err != nil || c.RecycleBytes > 0 && max(len(raw), out.Stats.DecodedBytes) > c.RecycleBytes ||
		c.RecycleFields > 0 && out.Stats.InputFields > c.RecycleFields {
		out.Recycled = true
		if closeErr := w.release(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}
	if err != nil {
		return out.stop(err, 0, 0)
	}
	if err := ctx.Err(); err != nil {
		return out.stop(err, HTTPStatusBudgetExceeded, 0)
	}
	return out, nil
}

// BulkInUse returns a point-in-time count of occupied bulk worker slots.
// This observation neither reserves a slot nor synchronizes worker completion.
func (p *HTTPPlan) BulkInUse() int {
	if p == nil {
		return 0
	}
	return len(p.bulkSlots)
}
