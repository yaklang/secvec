//go:build minirehs_regions

// Command secvec-http-bench measures one warmed, serial HTTP detector in
// memory. It neither sends requests nor records request contents in its report.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/pprof"
	"slices"
	"time"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/cmd/internal/benchflag"
	"github.com/yaklang/secvec/internal/offline"
)

type row struct {
	ID      uint32
	Request []byte
	Label   string
}

const maxRequest = 16 << 20

// load separates decoding and file I/O from inference. A limit is a hard
// error, since silently benchmarking a prefix would change the traffic mix.
func load(src io.Reader, format string, budget int64, maxBytes int) ([]row, error) {
	if maxBytes <= 0 || maxBytes > int(^uint(0)>>1)/2 {
		return nil, errors.New("invalid request byte limit")
	}
	var data []row
	var next func(*row) error
	switch format {
	case "jsonl":
		sc := bufio.NewScanner(src)
		sc.Buffer(nil, 2*maxBytes)
		next = func(r *row) error {
			if !sc.Scan() {
				if err := sc.Err(); err != nil {
					return err
				}
				return io.EOF
			}
			r.ID = uint32(len(data))
			if err := json.Unmarshal(sc.Bytes(), r); err != nil {
				return errors.New("invalid JSON or base64")
			}
			return nil
		}
	case "framed":
		br := bufio.NewReaderSize(src, 64<<10)
		next = func(r *row) error {
			f, err := offline.ReadFrame(br, min(int64(maxBytes), budget), nil)
			if err != nil {
				return err
			}
			r.ID, r.Label, r.Request = f.ID, [2]string{"benign", "attack"}[f.Label], f.Raw
			return nil
		}
	default:
		return nil, errors.New("expected jsonl or framed")
	}
	for i := 1; ; i++ {
		var r row
		err := next(&r)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("record %d: %w", i, err)
		}
		if len(r.Request) == 0 || len(r.Request) > maxBytes || int64(len(r.Request)) > budget {
			return nil, fmt.Errorf("record %d: empty or over byte limit", i)
		}
		switch r.Label {
		case "":
			r.Label = "unlabelled"
		case "benign", "attack":
		default:
			return nil, fmt.Errorf("record %d: invalid label", i)
		}
		budget -= int64(len(r.Request))
		data = append(data, r)
	}
	if len(data) == 0 {
		return nil, errors.New("empty dataset")
	}
	return data, nil
}

type counts struct {
	Pass   int `json:"pass"`
	Review int `json:"review"`
	Alert  int `json:"alert"`
}

var coverageNames = [...]struct {
	bit  secvec.HTTPScanIssue
	name string
}{
	{secvec.HTTPAmbiguousTarget, "ambiguous_target"},
	{secvec.HTTPMalformedHeader, "malformed_header"},
	{secvec.HTTPBodyLengthMismatch, "body_length"},
	{secvec.HTTPFramingConflict, "framing_conflict"},
	{secvec.HTTPTransferCoding, "transfer_coding"},
	{secvec.HTTPChunkFraming, "chunk_framing"},
	{secvec.HTTPContentCoding, "content_coding"},
	{secvec.HTTPCharsetError, "charset"},
	{secvec.HTTPMultipartFraming, "multipart"},
	{secvec.HTTPJSONFraming, "json"},
	{secvec.HTTPRPCFraming, "rpc"},
	{secvec.HTTPFieldLimit, "field_limit"},
	{secvec.HTTPPayloadLimit, "payload_limit"},
	{secvec.HTTPBodyDecodeLimit, "body_decode_limit"},
	{secvec.HTTPFieldDecodeLimit, "field_decode_limit"},
	{secvec.HTTPSelectionLimit, "selection_limit"},
	{secvec.HTTPMediaLimit, "media_limit"},
	{secvec.HTTPInputMissing, "input_missing"},
	{secvec.HTTPUnsupportedCoding, "unsupported_coding"},
	{secvec.HTTPJSONDepthLimit, "json_depth_limit"},
	{secvec.HTTPBulkBusy, "bulk_busy"},
}

var reviewNames = [...]struct {
	bit  secvec.HTTPReviewReason
	name string
}{
	{secvec.ReviewCoverageIncomplete, "coverage_incomplete"},
	{secvec.ReviewProtocolAmbiguous, "protocol_ambiguous"},
	{secvec.ReviewBudgetExceeded, "budget_exceeded"},
	{secvec.ReviewUnsupportedEncoding, "unsupported_encoding"},
	{secvec.ReviewEvidenceConflict, "evidence_conflict"},
	{secvec.ReviewFieldSelectionLoss, "field_selection_loss"},
	{secvec.ReviewUnknownContent, "unknown_content"},
	{secvec.ReviewBusinessMismatch, "business_mismatch"},
	{secvec.ReviewModelUncertain, "model_uncertain"},
	{secvec.ReviewCredentialIntegrity, "credential_integrity"},
	{secvec.ReviewEncodingAnomaly, "encoding_anomaly"},
	{secvec.ReviewInputMissing, "input_missing"},
}

type settings struct {
	Shadow           bool                     `json:"shadow,omitempty"`
	Workers          int                      `json:"workers"`
	Runs             int                      `json:"runs"`
	GOOS             string                   `json:"goos"`
	GOARCH           string                   `json:"goarch"`
	GoVersion        string                   `json:"go_version"`
	Format           string                   `json:"format"`
	ExpandAt         float32                  `json:"expand_at"`
	MaxFields        int                      `json:"max_fields"`
	MaxPayload       int                      `json:"max_payload_bytes"`
	MaxDecode        int                      `json:"max_decode_bytes"`
	StandardBytes    int                      `json:"standard_bytes"`
	RecordReserve    bool                     `json:"record_reserve,omitempty"`
	ContentDecoded   bool                     `json:"content_decoded"`
	WireMessage      bool                     `json:"wire_framing,omitempty"`
	UnfoldHeaders    bool                     `json:"unfold_headers,omitempty"`
	JSONContainers   bool                     `json:"json_containers,omitempty"`
	Base64JSON       bool                     `json:"base64_json,omitempty"`
	JSONSingleQuotes bool                     `json:"json_single_quotes,omitempty"`
	JSONBareKeys     bool                     `json:"json_bare_keys,omitempty"`
	MinK             int                      `json:"min_k"`
	MaxK             int                      `json:"max_k"`
	AgentEntries     int                      `json:"user_agent_cache_entries"`
	HeaderEntries    int                      `json:"header_cache_entries"`
	Content          string                   `json:"content_mode"`
	Structure        string                   `json:"structure_mode,omitempty"`
	StructureLimits  *offline.StructureLimits `json:"structure_limits,omitempty"`
	Scores           bool                     `json:"content_scores"`
	NormalizedScores bool                     `json:"normalized_scores,omitempty"`
	Profiling        bool                     `json:"profiling,omitempty"`
}

type report struct {
	ShadowActions        map[secvec.HTTPAction]int  `json:"shadow_actions,omitempty"`
	Structure            *secvec.HTTPStructureStats `json:"structure,omitempty"`
	Inner                *secvec.HTTPInnerStats     `json:"inner,omitempty"`
	Schema               string                     `json:"schema"`
	InputSHA256          string                     `json:"input_sha256"`
	RowsSHA256           string                     `json:"rows_sha256,omitempty"`
	Run                  int                        `json:"run"`
	InitNs               int64                      `json:"initialization_ns"`
	LoadNs               int64                      `json:"load_ns"`
	WarmNs               int64                      `json:"warmup_ns"`
	WarmN                int                        `json:"warmup_requests"`
	CPUNs                *int64                     `json:"process_cpu_ns"`
	PeakRSS              *int64                     `json:"process_peak_rss_bytes"`
	WorkerHeap           int64                      `json:"worker_go_heap_bytes"`
	AgentLookups         uint64                     `json:"user_agent_cache_lookups"`
	AgentHits            uint64                     `json:"user_agent_cache_hits"`
	AgentBytes           uint64                     `json:"user_agent_reused_bytes"`
	HeaderLookups        uint64                     `json:"header_cache_lookups"`
	HeaderHits           uint64                     `json:"header_cache_hits"`
	HeaderBytes          uint64                     `json:"header_reused_bytes"`
	CompletePayloadBytes int64                      `json:"complete_payload_bytes"`
	CompletePayloadMbit  float64                    `json:"complete_payload_Mbit_per_second"`
	ByFields             distribution               `json:"latency_by_fields"`
	ByK                  distribution               `json:"latency_by_k"`
	BySize               distribution               `json:"latency_by_bytes"`
	coverage             [len(coverageNames)]int
	reviews              [len(reviewNames)]int
	ReviewReasons        map[string]int             `json:"review_reasons"`
	ReviewBits           [len(reviewNames)]string   `json:"review_bits"`
	IssueBits            [len(coverageNames)]string `json:"issue_bits"`
	ScoredProfiles       int                        `json:"scored_profiles"`
	ScoredNormalized     int                        `json:"scored_normalized,omitempty"`
	Settings             settings                   `json:"settings"`
	Reasons              map[string]int             `json:"incomplete_reasons"`
	CompleteQPS          float64                    `json:"complete_requests_per_second"`
	PayloadMbit          float64                    `json:"payload_Mbit_per_second"`

	Requests          int                `json:"requests"`
	InputBytes        int64              `json:"input_bytes"`
	CompleteBytes     int64              `json:"complete_input_bytes"`
	PayloadBytes      int64              `json:"payload_bytes"`
	MediaBytes        int64              `json:"media_bytes"`
	ProtocolBytes     int64              `json:"protocol_bytes"`
	UnfoldedHeaders   int64              `json:"unfolded_headers,omitempty"`
	JSONRecordBreaks  int64              `json:"json_record_breaks,omitempty"`
	Base64JSONBytes   int64              `json:"base64_json_bytes,omitempty"`
	JSONSingleQuoted  int64              `json:"json_single_quoted,omitempty"`
	JSONBareKeys      int64              `json:"json_bare_keys,omitempty"`
	ProtocolAnomalies int                `json:"protocol_anomalies,omitempty"`
	UnfoldedBytes     int64              `json:"unfolded_bytes,omitempty"`
	Incomplete        int                `json:"incomplete"`
	OmittedFields     int64              `json:"omitted_fields"`
	ScoredReviews     int                `json:"scored_reviews"`
	Seconds           float64            `json:"seconds"`
	QPS               float64            `json:"requests_per_second"`
	InputMBs          float64            `json:"input_MB_per_second"`
	InputMbit         float64            `json:"input_Mbit_per_second"`
	CompleteMbit      float64            `json:"complete_input_Mbit_per_second"`
	P50               int64              `json:"p50_ns"`
	P95               int64              `json:"p95_ns"`
	P99               int64              `json:"p99_ns"`
	P999              int64              `json:"p999_ns"`
	Allocs            float64            `json:"go_allocs_per_request"`
	GoBytes           float64            `json:"go_bytes_per_request"`
	Verdicts          map[string]*counts `json:"by_label"`
}

// Rates include the whole measured interval, even when coverage is incomplete.
func (r *report) finish(ns []int64, dt time.Duration) {
	r.Requests = len(ns)
	r.Seconds = dt.Seconds()
	r.Reasons = make(map[string]int)
	r.ReviewReasons = make(map[string]int)
	for i, count := range r.reviews {
		r.ReviewBits[i] = reviewNames[i].name
		if count > 0 {
			r.ReviewReasons[reviewNames[i].name] = count
		}
	}
	for i, count := range r.coverage {
		r.IssueBits[i] = coverageNames[i].name
		if count > 0 {
			r.Reasons[coverageNames[i].name] = count
		}
	}
	r.CompleteQPS = float64(len(ns)-r.Incomplete) / r.Seconds
	r.PayloadMbit = 8 * float64(r.PayloadBytes) / 1e6 / r.Seconds
	r.CompletePayloadMbit = 8 * float64(r.CompletePayloadBytes) / 1e6 / r.Seconds
	r.QPS = float64(len(ns)) / r.Seconds
	r.InputMBs = float64(r.InputBytes) / 1e6 / r.Seconds
	r.InputMbit = 8 * r.InputMBs
	r.CompleteMbit = 8 * float64(r.CompleteBytes) / 1e6 / r.Seconds
	slices.Sort(ns)
	// Nearest rank, including the maximum of small samples.
	quantile := func(perMille int64) int64 { return ns[(int64(len(ns))*perMille-1)/1000] }
	r.P50, r.P95, r.P99, r.P999 = quantile(500), quantile(950), quantile(990), quantile(999)
}

type options struct {
	shadow         bool
	sha, format    string
	cpuProfile     string
	loadNs, initNs int64
	rows           io.Writer
	agentEntries   int
	headerEntries  int
	budget         secvec.HTTPByteBudget
	framing        secvec.HTTPFramingOptions
	content        string
	structure      string
	limits         offline.StructureLimits
	scores         bool
	normalized     bool
}

func scoreProfiles(w *secvec.HTTPRegionWorkspace, r *secvec.HTTPDetection, o options) (int, int, error) {
	n, decoded := 0, 0
	for i := range r.Regions.Fields {
		p, ok := w.RegionContentViews(i)
		if !ok {
			return 0, 0, errors.New("missing retained content")
		}
		if o.scores && !p.Raw.Scalar {
			if _, err := p.Raw.Vector.Scores(); err != nil {
				return 0, 0, err
			}
			n++
		}
		if o.normalized && p.NormalizedBytes > 0 {
			if _, err := p.Normalized.Scores(); err != nil {
				return 0, 0, err
			}
			decoded++
		}
	}
	return n, decoded, nil
}

// A build with secvec_clang_profile also has a native profile to flush.
// Go exits without invoking the C runtime's atexit handlers.
var flushNativeProfile func() error

func measure(data []row, runs int, cfg secvec.HTTPMultiConfig, out io.Writer, o options) error {
	if len(data) == 0 || runs < 1 {
		return errors.New("positive run count and nonempty dataset required")
	}
	now := time.Now()
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		return err
	}
	o.initNs += time.Since(now).Nanoseconds()
	ns := make([]int64, len(data))
	var samples series
	if o.rows != nil {
		samples, err = newSeries(len(data), runs)
		if err != nil {
			return err
		}
	}
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	var mode secvec.ContentMode
	switch o.content {
	case "", "off":
		o.content = "off"
	case "compact":
		mode = secvec.ContentCompact
	case "detailed":
		mode = secvec.ContentDetailed
	default:
		return errors.New("invalid content mode")
	}
	if o.agentEntries != 0 && o.headerEntries != 0 {
		return errors.New("select only one of -user-agent-cache and -header-cache")
	}
	cache, entries := w.SetUserAgentCache, o.agentEntries
	if o.headerEntries != 0 {
		cache, entries = w.SetHeaderCache, o.headerEntries
	}
	if mode == secvec.ContentOff && (o.scores || o.normalized) || mode != secvec.ContentOff && entries != 0 {
		return errors.New("content scores require content observations and observations disable header reuse")
	}
	if err := w.SetContentMode(mode); err != nil {
		return err
	}
	sm, err := secvec.ParseHTTPStructureMode(o.structure)
	if err != nil {
		return err
	}
	if err := o.limits.Check(sm != secvec.HTTPStructureOff); err != nil {
		return err
	}
	if sm == secvec.HTTPStructureOff {
		o.structure = ""
	} else {
		if entries != 0 {
			return errors.New("structure observation requires live lanes, disable header reuse")
		}
		if err := w.SetStructureOptions(secvec.HTTPStructureOptions{Mode: sm, Track: o.limits.Track(), CookiePercent: o.limits.CookiePercent}); err != nil {
			return err
		}
	}
	w.SetFramingOptions(o.framing)
	if err := w.SetByteBudget(o.budget); err != nil {
		return err
	}
	warmN := min(512, len(data))
	shadow := secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete}
	warm := time.Now()
	for i := 0; i < warmN; i++ {
		var result secvec.HTTPDetection
		var err error
		if o.shadow {
			result, _, err = d.ShadowInto(data[i].Request, cfg, nil, &w, shadow)
		} else {
			result, err = d.DetectInto(data[i].Request, cfg, nil, &w)
		}
		if err == nil && (o.scores || o.normalized) {
			_, _, err = scoreProfiles(&w, &result, o)
		}
		if err != nil {
			return fmt.Errorf("warmup record %d: %w", i+1, err)
		}
	}
	warmNs := time.Since(warm).Nanoseconds()
	reports := make([]report, 0, runs)
	var profile *os.File
	if o.cpuProfile != "" {
		profile, err = os.OpenFile(o.cpuProfile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		if err := pprof.StartCPUProfile(profile); err != nil {
			return errors.Join(err, profile.Close())
		}
		defer func() {
			if profile != nil { // early return during a traversal
				pprof.StopCPUProfile()
				profile.Close()
			}
		}()
	}
	for j := 0; j < runs; j++ {
		// Warm detector storage, but never count a hit on a previous
		// traversal or on the prefix used for setup.
		initNs := o.initNs
		if entries != 0 {
			now = time.Now()
			if err := cache(entries); err != nil {
				return err
			}
			initNs += time.Since(now).Nanoseconds()
		}
		r := report{
			Schema: "secvec.http.bench.v2", InputSHA256: o.sha, Run: j + 1,
			InitNs: initNs, LoadNs: o.loadNs, WarmNs: warmNs, WarmN: warmN,
			Verdicts: map[string]*counts{"benign": {}, "attack": {}, "unlabelled": {}},
			Settings: settings{
				Shadow: o.shadow,
				GOOS:   runtime.GOOS, GOARCH: runtime.GOARCH, GoVersion: runtime.Version(),
				Format: o.format, Workers: 1, Runs: runs, ExpandAt: cfg.Selection.ExpandAt,
				MaxFields: cfg.Limits.MaxRegions, MaxPayload: cfg.Limits.MaxBytes,
				MaxDecode: cfg.MaxDecodeBytes, ContentDecoded: cfg.ContentDecoded,
				WireMessage: o.framing.WireMessage, UnfoldHeaders: o.framing.UnfoldHeaders,
				JSONContainers: o.framing.JSONContainers, Base64JSON: o.framing.Base64JSON,
				JSONSingleQuotes: o.framing.JSONSingleQuotes, JSONBareKeys: o.framing.JSONBareKeys,
				MinK: cfg.Selection.MinK, MaxK: cfg.Selection.MaxK, AgentEntries: o.agentEntries, HeaderEntries: o.headerEntries,
				Content: o.content, Scores: o.scores, NormalizedScores: o.normalized,
				StandardBytes: o.budget.StandardBytes, RecordReserve: o.budget.RecordReserve,
				Profiling: o.cpuProfile != "" || flushNativeProfile != nil, Structure: o.structure,
			},
		}
		if o.shadow {
			r.ShadowActions = make(map[secvec.HTTPAction]int, 4)
		}
		if o.structure != "" {
			r.Structure = new(secvec.HTTPStructureStats)
			r.Settings.StructureLimits = &o.limits
			if o.limits.InnerLanguages != 0 {
				r.Inner = new(secvec.HTTPInnerStats)
			}
		}
		var a, b runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&a)
		cpu0, _, have0 := offline.ProcessUsage()
		start := time.Now()
		for i, ex := range data {
			t := time.Now()
			var result secvec.HTTPDetection
			var err error
			var advice secvec.HTTPShadowDecision
			if o.shadow {
				result, advice, err = d.ShadowInto(ex.Request, cfg, nil, &w, shadow)
			} else {
				result, err = d.DetectInto(ex.Request, cfg, nil, &w)
			}
			if err == nil && (o.scores || o.normalized) {
				var n, decoded int
				n, decoded, err = scoreProfiles(&w, &result, o)
				r.ScoredProfiles += n
				r.ScoredNormalized += decoded
			}
			ns[i] = time.Since(t).Nanoseconds()
			if o.shadow {
				r.ShadowActions[advice.Action]++
			}
			if s := r.Structure; s != nil {
				x := w.StructureStats()
				s.Admitted += x.Admitted
				s.Scalar += x.Scalar
				s.Deferred += x.Deferred
				s.BudgetSkipped += x.BudgetSkipped
				s.Observed += x.Observed
				s.Retained += x.Retained
				s.Limited += x.Limited
				s.FieldErrors += x.FieldErrors
				s.MapLimits += x.MapLimits
				s.SharedFields += x.SharedFields
				if a := r.Inner; a != nil {
					_, fields := w.InnerSummary()
					a.Observed += fields.Observed
					a.WithRegions += fields.WithRegions
					a.Matched += fields.Matched
					a.Limited += fields.Limited
					a.Retained += fields.Retained
				}
				for j := range x.Bytes {
					s.Bytes[j] += x.Bytes[j]
					s.Processed[j] += x.Processed[j]
				}
			}
			if err != nil {
				return fmt.Errorf("record %d: %w", i+1, err)
			}
			n := int64(len(ex.Request))
			r.BySize.add(len(ex.Request), ns[i])
			r.ByFields.add(result.Regions.Stats.InputFields, ns[i])
			r.ByK.add(len(result.Regions.Fields), ns[i])
			why := result.ReviewReasons()
			if o.rows != nil {
				x := details(&result, why)
				if j != 0 && samples.stats[i] != x {
					return fmt.Errorf("nondeterministic result at record %d", i+1)
				}
				samples.stats[i] = x
			}
			r.InputBytes += n
			r.PayloadBytes += int64(result.Regions.Stats.PayloadBytes)
			r.ProtocolBytes += int64(result.Regions.Stats.ProtocolBytes)
			r.UnfoldedHeaders += int64(result.Regions.Stats.UnfoldedHeaders)
			r.JSONRecordBreaks += int64(result.Regions.Stats.JSONRecordBreaks)
			r.Base64JSONBytes += int64(result.Regions.Stats.Base64JSONBytes)
			r.JSONSingleQuoted += int64(result.Regions.Stats.JSONSingleQuoted)
			r.JSONBareKeys += int64(result.Regions.Stats.JSONBareKeys)
			r.UnfoldedBytes += int64(result.Regions.Stats.UnfoldedBytes)
			if result.Regions.Stats.ProtocolAnomaly() {
				r.ProtocolAnomalies++
			}
			r.MediaBytes += int64(result.Regions.Stats.MediaBytes)
			if result.Incomplete {
				r.Incomplete++
				issues := result.Regions.CoverageIssues()
				for k, reason := range coverageNames {
					if issues&reason.bit != 0 {
						r.coverage[k]++
					}
				}
			} else {
				r.CompletePayloadBytes += int64(result.Regions.Stats.PayloadBytes)
				r.CompleteBytes += n
			}
			r.OmittedFields += int64(result.Regions.Stats.OmittedFields)
			if result.ReviewFields > 0 {
				r.ScoredReviews++
			}
			c := r.Verdicts[ex.Label]
			switch {
			case result.Alert:
				c.Alert++
			case result.Review:
				c.Review++
				for k, reason := range reviewNames {
					if why&reason.bit != 0 {
						r.reviews[k]++
					}
				}
			default:
				c.Pass++
			}
		}
		elapsed := time.Since(start)
		cpu1, peak, have1 := offline.ProcessUsage()
		runtime.ReadMemStats(&b)
		r.AgentLookups, r.AgentHits, r.AgentBytes = w.UserAgentCacheStats()
		r.HeaderLookups, r.HeaderHits, r.HeaderBytes = w.HeaderCacheStats()
		if have0 && have1 {
			cpu := cpu1 - cpu0
			r.CPUNs, r.PeakRSS = &cpu, &peak
		}
		if o.rows != nil {
			copy(samples.times[j*len(data):], ns)
		}
		r.Allocs = float64(b.Mallocs-a.Mallocs) / float64(len(data))
		r.GoBytes = float64(b.TotalAlloc-a.TotalAlloc) / float64(len(data))
		r.finish(ns, elapsed)
		reports = append(reports, r)
	}
	if profile != nil {
		pprof.StopCPUProfile()
		err = profile.Close()
		profile = nil
		if err != nil {
			return err
		}
	}
	if flushNativeProfile != nil {
		if err := flushNativeProfile(); err != nil {
			return err
		}
	}
	live, err := retainedHeap(&w)
	runtime.KeepAlive(data)
	runtime.KeepAlive(ns)
	runtime.KeepAlive(d)
	if err != nil {
		return err
	}
	if o.rows != nil {
		// One file contains every traversal in input order. Bind the
		// serialized bytes (including newlines) outside the timed loop.
		digest := sha256.New()
		if err := samples.write(io.MultiWriter(o.rows, digest), data, runs); err != nil {
			return err
		}
		reports[0].RowsSHA256 = hex.EncodeToString(digest.Sum(nil))
	}
	enc := json.NewEncoder(out)
	for i := range reports {
		reports[i].WorkerHeap = live
		if err := enc.Encode(&reports[i]); err != nil {
			return err
		}
	}
	return nil
}

func benchmark(src io.Reader, out io.Writer, cfg secvec.HTTPMultiConfig, format string, budget int64, maxBytes, runs int, rows string, o options) error {
	start := time.Now()
	h := sha256.New()
	data, err := load(io.TeeReader(src, h), format, budget, maxBytes)
	if err != nil {
		return err
	}
	o.sha, o.format, o.loadNs = hex.EncodeToString(h.Sum(nil)), format, time.Since(start).Nanoseconds()
	if rows == "" {
		return measure(data, runs, cfg, out, o)
	}
	f, err := os.OpenFile(rows, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	o.rows = f
	err = measure(data, runs, cfg, out, o)
	return errors.Join(err, f.Close())
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "observe" {
		if err := observeHTTP(os.Args[2:], os.Stdin, os.Stdout); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return
			}
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	format := flag.String("format", "jsonl", "input on stdin, jsonl (base64 request and optional benign/attack label) or framed (big-endian ID, byte label, big-endian length, request)")
	runs := flag.Int("runs", 3, "timed traversals of the input")
	capBytes := flag.Int64("max-bytes", 256<<20, "maximum sum of request lengths in bytes")
	maxBytes := flag.Int("max-request-bytes", maxRequest, "maximum bytes in a single request")
	rows := flag.String("rows", "", "new per-record JSONL output file, written outside timing")
	profile := flag.String("cpuprofile", "", "write a new Go CPU profile after warmup (training runs only)")
	agents := flag.Int("user-agent-cache", 0, "worker-local neutral User-Agent entries (0 disables, max 4096)")
	headers := flag.Int("header-cache", 0, "worker-local neutral browser metadata entries, including User-Agent (0 disables, max 4096)")
	var budget secvec.HTTPByteBudget
	var framing secvec.HTTPFramingOptions
	benchflag.BindFraming(flag.CommandLine, &framing)
	flag.IntVar(&budget.StandardBytes, "standard-bytes", 0, "reserve upper payload and field limits for plain bodies and uploads (zero for uniform limits)")
	flag.BoolVar(&budget.RecordReserve, "record-reserve", false, "share the reserve across JSON and form fields, keeping -standard-bytes per field")
	content := flag.String("content-mode", "off", "collect content profiles: off, compact, detailed")
	structure := flag.String("structure", "off", "collect structure projections: off, container, adaptive, selected, all")
	var limits offline.StructureLimits
	limits.Bind(flag.CommandLine)
	scores := flag.Bool("content-scores", false, "include class scores for every retained non-scalar profile")
	shadow := flag.Bool("shadow", false, "measure advisory enforcement assuming complete input records")
	normalized := flag.Bool("normalized-scores", false, "include class scores for complete retained decoder outputs")
	start := time.Now()
	cfg, err := secvec.DefaultHTTPScreenConfig()
	initNs := time.Since(start).Nanoseconds()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	flag.IntVar(&cfg.Limits.MaxRegions, "max-fields", cfg.Limits.MaxRegions, "per-request field budget")
	flag.IntVar(&cfg.Limits.MaxBytes, "max-payload-bytes", cfg.Limits.MaxBytes, "per-request field byte budget")
	flag.IntVar(&cfg.MaxDecodeBytes, "max-decode-bytes", cfg.MaxDecodeBytes, "decoder output limit per stage")
	flag.BoolVar(&cfg.ContentDecoded, "content-decoded", false, "input is already content-decoded by a trusted upstream")
	flag.IntVar(&cfg.Selection.MinK, "min-k", cfg.Selection.MinK, "minimum retained fields")
	flag.IntVar(&cfg.Selection.MaxK, "max-k", cfg.Selection.MaxK, "maximum retained fields")
	flag.Parse()
	runtime.GOMAXPROCS(1)
	if flag.NArg() != 0 || *runs < 1 || *runs > 10000 || *capBytes < 1 || *agents < 0 || *agents > 4096 || *headers < 0 || *headers > 4096 || cfg.MaxDecodeBytes <= 0 || cfg.Limits.MaxBytes <= 0 || cfg.Limits.MaxRegions <= 0 {
		flag.Usage()
		os.Exit(2)
	}
	err = benchmark(os.Stdin, os.Stdout, cfg, *format, *capBytes, *maxBytes, *runs, *rows, options{shadow: *shadow, initNs: initNs, agentEntries: *agents, headerEntries: *headers, content: *content, structure: *structure, limits: limits, scores: *scores, normalized: *normalized, budget: budget, framing: framing, cpuProfile: *profile})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
