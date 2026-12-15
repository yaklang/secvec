// Package telemetry collects bounded, local histograms for a shadow detector.
// It has no network, storage or learning hooks. Allocate one Window per worker,
// trusted scope and model version. Finish an interval before switching models.
// Even aggregate data needs access controls. Group IDs are pseudonymous.
package telemetry

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/bits"
	"sort"
)

const schema = "secvec.shadow.window.v1"

// Scope holds two keyed, domain-separated 128-bit identifiers. Build it once
// from configured service and route group names, never from request data.
// Rotate the key between unrelated studies. Keep it outside the reports.
type Scope struct{ app, route [16]byte }

func NewScope(key [32]byte, application, routeGroup string) (Scope, error) {
	if key == [32]byte{} || len(application) == 0 || len(application) > 256 || len(routeGroup) == 0 || len(routeGroup) > 256 {
		return Scope{}, errors.New("telemetry: require a random secret and bounded group names")
	}
	hash := func(domain string, parent [16]byte, label string) (v [16]byte) {
		mac := hmac.New(sha256.New, key[:])
		mac.Write([]byte(domain))
		mac.Write(parent[:])
		mac.Write([]byte(label))
		copy(v[:], mac.Sum(nil))
		return
	}
	a := hash("secvec.application.v1", [16]byte{}, application)
	return Scope{a, hash("secvec.route.v1", a, routeGroup)}, nil
}

// Config uses SHA-256 digests of the release, model bundle and effective
// configuration. Use trusted manifests. A digest does not authenticate a file.
// Interval is a collector-issued sequence number shared across workers.
type Config struct {
	Engine, Model, Settings [32]byte
	Scope                   Scope
	Worker                  uint16
	Interval                uint64
}

const (
	maxClusters     = 128
	minClusterCount = 5
)

// Histogram bins are zero, then [1,2), [2,4), ... capped at [2^31,+inf).
// Latency (ns) uses the same boundaries with an extra missing bin at index 0.
// Scores have one missing bin then ten deciles, with 1 in the last bin.
type histograms struct {
	Bytes   [33]uint64 `json:"bytes"`
	Fields  [33]uint64 `json:"fields"`
	Kept    [33]uint64 `json:"kept"`
	Latency [34]uint64 `json:"latency_ns"`
	Score   [11]uint64 `json:"request_score"`
	Risk    [11]uint64 `json:"field_risk"`
	Media   [9]uint64  `json:"media"`
	Depth   [5]uint64  `json:"encoding_depth"` // unavailable, zero, one, two, three or more
	// null, ALLOW, OBSERVE, REVIEW, WOULD_BLOCK. No actual BLOCK action.
	Action [5]uint64 `json:"action"`
	// pass, alert, review, incomplete without a decision, error.
	Decision [5]uint64 `json:"decision"`
	// Support is unknown, neither high, one high, or both high.
	Support [4]uint64 `json:"support"`
	// None, busy, closed, admission cap, timeout, canceled, invalid
	// configuration, other error, invalid instrumentation.
	Failure [9]uint64 `json:"failure"`
}

type totals struct {
	Count      uint64 `json:"count"`
	Incomplete uint64 `json:"incomplete"`
	Protocol   uint64 `json:"protocol"`
	Policy     uint64 `json:"policy"`
	Unknown    uint64 `json:"unknown"`
	Invalid    uint64 `json:"invalid"`
	// Union of alert, review, observe, uncertain and failed requests.
	Intervention uint64     `json:"intervention"`
	Hist         histograms `json:"hist"`
}

// Only coarse typed features can become a cluster key. A field ordinal,
// name, value, error string or URL cannot enter the report.
type signature struct {
	Decision uint8  `json:"decision"`
	Action   uint8  `json:"action"`
	Media    uint8  `json:"media"`
	Location uint8  `json:"location"`
	Role     uint8  `json:"role"`
	Family   uint8  `json:"family"`
	Behavior uint8  `json:"behavior"`
	Basis    uint8  `json:"basis"`
	Depth    uint8  `json:"depth"`
	Status   uint16 `json:"status"`
	Review   uint16 `json:"review"`
	Issues   uint32 `json:"issues"`
	Reasons  uint32 `json:"reasons"`
}

type cluster struct {
	signature
	Count uint64 `json:"count"`
}

type report struct {
	Schema      string `json:"schema"`
	Engine      string `json:"engine_sha256"`
	Model       string `json:"model_sha256"`
	Settings    string `json:"config_sha256"`
	Application string `json:"application_id"`
	Route       string `json:"route_group"`
	Worker      uint16 `json:"worker"`
	Interval    uint64 `json:"interval"`
	totals
	Small    uint64    `json:"small"`
	Overflow uint64    `json:"overflow"`
	Clusters []cluster `json:"clusters"`
}

// Window owns all counters. Access it from one goroutine at a time. Its
// fixed table never grows, even on adversarially diverse input.
type Window struct {
	config   Config
	totals   totals
	index    map[signature]uint8
	clusters [maxClusters]cluster
	used     int
	overflow uint64
}

func New(c Config) (*Window, error) {
	if c.Engine == [32]byte{} || c.Model == [32]byte{} || c.Settings == [32]byte{} || c.Scope.app == [16]byte{} || c.Scope.route == [16]byte{} || c.Interval == 0 {
		return nil, errors.New("telemetry: missing version, scope or interval")
	}
	return &Window{config: c, index: make(map[signature]uint8, maxClusters)}, nil
}

func bin(n int) int { return min(bits.Len64(uint64(max(0, n))), 32) }

func (w *Window) count(k signature) {
	if i, ok := w.index[k]; ok {
		w.clusters[i].Count++
		return
	}
	if w.used == len(w.clusters) {
		w.overflow++
		return
	}
	w.index[k] = uint8(w.used)
	w.clusters[w.used] = cluster{k, 1}
	w.used++
}

// MarshalJSON produces one immutable window. Counts include every request.
// Cells under five observations and untracked cells have separate totals.
// Suppression of small cells does not imply differential privacy.
func (w *Window) MarshalJSON() ([]byte, error) {
	if w == nil || w.index == nil {
		return nil, errors.New("telemetry: uninitialized window")
	}
	c := &w.config
	r := report{Schema: schema, Engine: hex.EncodeToString(c.Engine[:]), Model: hex.EncodeToString(c.Model[:]), Settings: hex.EncodeToString(c.Settings[:]),
		Application: hex.EncodeToString(c.Scope.app[:]), Route: hex.EncodeToString(c.Scope.route[:]), Worker: c.Worker, Interval: c.Interval,
		totals: w.totals, Overflow: w.overflow, Clusters: make([]cluster, 0, w.used)}
	for _, v := range w.clusters[:w.used] {
		if v.Count < minClusterCount {
			r.Small += v.Count
			continue
		}
		r.Clusters = append(r.Clusters, v)
	}
	// Stable order by count, preserving admission order for ties.
	sort.SliceStable(r.Clusters, func(i, j int) bool { return r.Clusters[i].Count > r.Clusters[j].Count })
	return json.Marshal(&r)
}
