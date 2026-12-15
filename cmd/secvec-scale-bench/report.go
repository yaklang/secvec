package main

import (
	"bytes"
	"math"
	"slices"
	"strconv"
)

type percentiles struct {
	P50  int64   `json:"p50_ns"`
	P95  int64   `json:"p95_ns"`
	P99  int64   `json:"p99_ns"`
	P999 int64   `json:"p999_ns"`
	Max  int64   `json:"max_ns"`
	Mean float64 `json:"mean_ns"`
}
type group struct {
	Records         int          `json:"records"`
	Bytes           int64        `json:"bytes"`
	Fields          int64        `json:"fields"`
	Selected        int64        `json:"selected"`
	PayloadBytes    int64        `json:"payload_bytes"`
	Alerts          int          `json:"alerts"`
	Reviews         int          `json:"reviews"`
	Complete        int          `json:"complete"`
	CompleteBytes   int64        `json:"complete_input_bytes"`
	CompletePayload int64        `json:"complete_payload_bytes"`
	Service         percentiles  `json:"service"`
	Queue           *percentiles `json:"queue,omitempty"`
	EndToEnd        *percentiles `json:"end_to_end,omitempty"`
}
type report struct {
	Schema          string            `json:"schema"`
	Settings        settings          `json:"settings"`
	Run             int               `json:"run"`
	OS              string            `json:"os"`
	Arch            string            `json:"arch"`
	Go              string            `json:"go"`
	CGO             string            `json:"cgo"`
	Processors      int               `json:"gomaxprocs"`
	Engine          string            `json:"engine_sha256"`
	Models          map[string]string `json:"models_sha256,omitempty"`
	Input           string            `json:"input_sha256"`
	Reference       string            `json:"reference_sha256"`
	Records         int               `json:"records"`
	InputBytes      int64             `json:"input_bytes"`
	CompleteBytes   int64             `json:"complete_input_bytes"`
	PayloadBytes    int64             `json:"payload_bytes"`
	CompletePayload int64             `json:"complete_payload_bytes"`
	Fields          int64             `json:"fields"`
	Selected        int64             `json:"selected"`
	Segments        int64             `json:"segments"`
	Available       int               `json:"rank_available"`
	Bound           int               `json:"rank_bound"`
	Scored          int64             `json:"scored_values"`
	Unavailable     int64             `json:"unavailable_values"`
	Scalars         int64             `json:"scalar_values"`
	Identifiers     int64             `json:"identifiers"`
	Alerts          int               `json:"alerts"`
	Reviews         int               `json:"reviews"`
	Protocol        int               `json:"protocol_anomalies"`
	Violations      int               `json:"policy_violations"`
	Passes          int               `json:"complete_passes"`
	Incomplete      int               `json:"incomplete"`
	Issues          map[uint32]int    `json:"incomplete_issue_masks,omitempty"`
	WouldBlock      int               `json:"would_block"`
	AdviceReview    int               `json:"advice_review"`
	Elapsed         int64             `json:"elapsed_ns"`
	QPS             float64           `json:"qps"`
	FullQPS         float64           `json:"complete_qps"`
	Mbps            float64           `json:"input_mbps"`
	Full            float64           `json:"complete_input_mbps"`
	Payload         float64           `json:"payload_mbps"`
	FullPayload     float64           `json:"complete_payload_mbps"`
	PerWorker       float64           `json:"complete_mbps_per_worker"`
	PerCPU          *float64          `json:"complete_mbps_per_cpu_second"`
	NSByte          *float64          `json:"ns_per_input_byte"`
	NSRecord        float64           `json:"elapsed_ns_per_record"`
	CPU             *int64            `json:"cpu_ns"`
	Used            *float64          `json:"average_cpu_cores"`
	Allocs          float64           `json:"go_allocs_per_record"`
	Bytes           float64           `json:"go_bytes_per_record"`
	AllocRate       float64           `json:"go_allocated_bytes_per_second"`
	GC              uint32            `json:"gc_cycles"`
	Pause           uint64            `json:"gc_pause_ns"`
	Peak            *int64            `json:"peak_rss_bytes"`
	HeapStart       uint64            `json:"start_heap_bytes"`
	HeapEnd         uint64            `json:"end_heap_bytes"`
	WorkerHeap      int64             `json:"estimated_retained_bytes_per_worker"`
	Service         percentiles       `json:"service"`
	Queue           *percentiles      `json:"queue,omitempty"`
	QueueDepth      *float64          `json:"average_queue_depth,omitempty"`
	PeakQueueDepth  *int              `json:"peak_queue_depth,omitempty"`
	EndToEnd        percentiles       `json:"end_to_end"`
	FirstLag        *percentiles      `json:"first_quarter_queue,omitempty"`
	LastLag         *percentiles      `json:"last_quarter_queue,omitempty"`
	Drain           int64             `json:"after_last_arrival_ns,omitempty"`
	Groups          map[string]group  `json:"groups"`

	// Mutually exclusive within Incomplete. The first two are also
	// included in the corresponding overall verdict counts.
	IncompleteAlerts  int `json:"incomplete_alerts"`
	IncompleteReviews int `json:"incomplete_reviews"`
	IncompleteOnly    int `json:"incomplete_only"`

	businessReport
}
type relationCounts struct {
	Records int `json:"records"`
	Matched int `json:"matched"`
	Alerts  int `json:"alerts"`
	Reviews int `json:"reviews"`
}
type businessReport struct {
	RelationReference string                    `json:"business_relation_sha256,omitempty"`
	BusinessRelations map[string]relationCounts `json:"business_relations,omitempty"`
	BusinessReference string                    `json:"business_reference_sha256,omitempty"`
	BusinessStatuses  map[string]int            `json:"business_statuses,omitempty"`
	BusinessGaps      map[string]int            `json:"business_gaps,omitempty"`
}

func distribution(v []int64) percentiles {
	var mean float64
	for _, x := range v {
		mean += float64(x)
	}
	slices.Sort(v)
	at := func(p float64) int64 { return v[int(math.Ceil(p*float64(len(v))))-1] }
	return percentiles{at(.5), at(.95), at(.99), at(.999), v[len(v)-1], mean / float64(len(v))}
}

func lengthGroup(n int) string {
	switch {
	case n == 0:
		return "bytes/0"
	case n <= 128:
		return "bytes/1-128"
	case n <= 512:
		return "bytes/129-512"
	case n <= 2048:
		return "bytes/513-2048"
	case n <= 8192:
		return "bytes/2049-8192"
	default:
		return "bytes/8193+"
	}
}

func workGroup(mode string, v observation) string {
	if mode == "semantic" {
		switch {
		case v.Segments > 1:
			return "semantic/multi_segment"
		case !v.Available:
			return "semantic/unavailable"
		case v.Terminals == 0:
			return "semantic/raw"
		case v.Terminals == 1:
			return "semantic/one_terminal"
		default:
			return "semantic/multiple_terminal"
		}
	}
	if mode == "payload" || mode == "payload-pooled" {
		if v.Segments > 1 {
			return "payload/multi_segment"
		}
		return "payload/zero_or_one_segment"
	}
	switch {
	case v.Fields == 0:
		return "fields/0"
	case v.Fields <= 4:
		return "fields/1-4"
	case v.Fields <= 16:
		return "fields/5-16"
	case v.Fields <= 64:
		return "fields/17-64"
	default:
		return "fields/65+"
	}
}

// Only a descriptive bucket for offline timing, never used to parse a
// request or to choose a detector. Keep unrecognized labels out of JSON.
func mediaGroup(raw []byte) string {
	_, rest, ok := bytes.Cut(raw, []byte{'\n'})
	if !ok {
		return "media/unknown"
	}
	name := ""
	for {
		line, next, ok := bytes.Cut(rest, []byte{'\n'})
		if !ok {
			return "media/unknown"
		}
		rest = next
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if len(line) == 0 {
			if name != "" {
				return name
			}
			if len(rest) == 0 {
				return "media/no-body"
			}
			return "media/unspecified"
		}
		k, v, ok := bytes.Cut(line, []byte{':'})
		if !ok || !bytes.EqualFold(bytes.TrimSpace(k), []byte("Content-Type")) {
			continue
		}
		if name != "" {
			return "media/repeated"
		}
		v, _, _ = bytes.Cut(v, []byte{';'})
		v = bytes.ToLower(bytes.TrimSpace(v))
		switch {
		case bytes.Equal(v, []byte("application/json")), bytes.HasSuffix(v, []byte("+json")):
			name = "media/json"
		case bytes.Equal(v, []byte("application/x-www-form-urlencoded")):
			name = "media/form"
		case bytes.HasPrefix(v, []byte("multipart/")):
			name = "media/multipart"
		case bytes.Equal(v, []byte("application/xml")), bytes.Equal(v, []byte("text/xml")), bytes.HasSuffix(v, []byte("+xml")):
			name = "media/xml"
		case bytes.HasPrefix(v, []byte("application/grpc")), bytes.Equal(v, []byte("application/x-protobuf")):
			name = "media/rpc"
		default:
			name = "media/other"
		}
	}
}

// Count scheduled but unstarted requests immediately after each arrival.
// A worker starting at that instant removes its request immediately. The
// peak must occur at an arrival, even if workers start out of order.
func peakQueue(times []sample, rate int64, starts []int64) int {
	clear(starts)
	last := int64(due(len(times)-1, rate))
	for i, t := range times {
		at := int64(due(i, rate))
		wait := max(0, t.queue)
		if wait > last-at {
			continue // unstarted through the final arrival
		}
		// First arrival at or after start. Bounding start by last
		// caps the product at (len(times)-1)*1e9.
		j := ((at+wait)*rate + 999999999) / 1e9
		starts[j]++
	}
	var peak, waiting int
	for _, count := range starts {
		waiting += 1 - int(count)
		peak = max(peak, waiting)
	}
	return peak
}

// Reuse one scratch slice for all group histograms. Compute end-to-end
// latency for each request before sorting since quantiles do not add.
func (g *group) summarize(indices []int, times []sample, scratch []int64, scheduled bool) {
	buf := scratch[:len(indices)]
	for j, i := range indices {
		buf[j] = times[i].service
	}
	g.Service = distribution(buf)
	if scheduled {
		for j, i := range indices {
			buf[j] = times[i].queue
		}
		queue := distribution(buf)
		for j, i := range indices {
			buf[j] = times[i].service + times[i].queue
		}
		total := distribution(buf)
		g.Queue, g.EndToEnd = &queue, &total
	}
}

// Reporting is outside the timer. Incomplete findings can overlap
// alerts and reviews. They never enter the complete pass counter.
func (r *report) finish(rows []input, times []sample) {
	n := len(rows)
	r.Records = n
	r.Issues = make(map[uint32]int)
	r.Groups = make(map[string]group)
	groups := make(map[string][]int)
	service := make([]int64, n)
	for i, row := range rows {
		v := row.want
		size := int64(len(row.raw))
		r.InputBytes += size
		r.PayloadBytes += int64(v.Payload)
		r.Fields += int64(v.Fields)
		r.Selected += int64(v.Selected)
		r.Segments += int64(v.Segments)
		if v.Available {
			r.Available++
		}
		if v.Bound {
			r.Bound++
		}
		r.Scored += int64(v.Scored)
		r.Scalars += int64(v.Scalars)
		r.Unavailable += int64(v.Unavailable)
		r.Identifiers += int64(v.Identifiers)
		if v.WouldBlock {
			r.WouldBlock++
		}
		if v.AdviceReview {
			r.AdviceReview++
		}
		if v.Protocol {
			r.Protocol++
		}
		if v.Policy != 0 {
			r.Violations++
		}
		coverage := "coverage/complete"
		if v.Incomplete {
			coverage = "coverage/incomplete"
			r.Incomplete++
			r.Issues[v.Issues]++
			switch {
			case v.Alert:
				r.IncompleteAlerts++
			case v.Review:
				r.IncompleteReviews++
			default:
				r.IncompleteOnly++
			}
		} else {
			r.CompleteBytes += size
			r.CompletePayload += int64(v.Payload)
		}
		switch {
		case v.Alert:
			r.Alerts++
		case v.Review:
			r.Reviews++
		case !v.Incomplete:
			r.Passes++
		}
		service[i] = times[i].service
		keys := [5]string{lengthGroup(int(size)), workGroup(r.Settings.Mode, v), coverage}
		// One anonymous bucket per frame. Include every abstention,
		// even when security coverage and business coverage differ.
		if v.businessCenter != 0 {
			keys[4] = "business/center/" + strconv.Itoa(int(v.businessCenter))
		} else if v.businessStatus != "" {
			keys[4] = "business/" + v.businessStatus
		}
		switch r.Settings.Mode {
		case "http", "shadow", "http-semantic":
			keys[3] = mediaGroup(row.raw)
		case "semantic":
			k := "terminal/zero"
			if v.Terminals == 1 {
				k = "terminal/one"
			} else if v.Terminals > 1 {
				k = "terminal/multiple"
			}
			keys[3] = k
		}
		for _, key := range keys {
			if key == "" {
				continue
			}
			g := r.Groups[key]
			g.Records++
			g.Bytes += size
			g.Fields += int64(v.Fields)
			g.Selected += int64(v.Selected)
			g.PayloadBytes += int64(v.Payload)
			if v.Alert {
				g.Alerts++
			}
			if v.Review {
				g.Reviews++
			}
			if !v.Incomplete {
				g.Complete++
				g.CompleteBytes += size
				g.CompletePayload += int64(v.Payload)
			}
			r.Groups[key] = g
			groups[key] = append(groups[key], i)
		}
	}
	r.Service = distribution(service)
	for name, seq := range groups {
		g := r.Groups[name]
		g.summarize(seq, times, service, r.Settings.Rate > 0)
		r.Groups[name] = g
	}
	r.EndToEnd = r.Service
	if r.Settings.Rate > 0 {
		lag := make([]int64, n)
		peak := peakQueue(times, r.Settings.Rate, lag)
		r.PeakQueueDepth = &peak
		for i, s := range times {
			lag[i] = s.queue
			service[i] = s.service + s.queue
		}
		q := max(1, n/4)
		first, last := distribution(lag[:q]), distribution(lag[n-q:])
		all := distribution(lag)
		r.FirstLag, r.LastLag, r.Queue = &first, &last, &all
		// Integral of outstanding but unstarted work, from the first
		// scheduled arrival through the last completion, including drain.
		depth := all.Mean * float64(n) / float64(r.Elapsed)
		r.QueueDepth = &depth
		r.EndToEnd = distribution(service)
		r.Drain = r.Elapsed - due(n-1, r.Settings.Rate).Nanoseconds()
	}
	sec := float64(r.Elapsed) / 1e9
	r.QPS = float64(n) / sec
	r.FullQPS = float64(n-r.Incomplete) / sec
	r.Mbps = float64(r.InputBytes) * 8e-6 / sec
	r.Full = float64(r.CompleteBytes) * 8e-6 / sec
	r.Payload = float64(r.PayloadBytes) * 8e-6 / sec
	r.FullPayload = float64(r.CompletePayload) * 8e-6 / sec
	r.PerWorker = r.Full / float64(r.Settings.Workers)
	r.NSRecord = float64(r.Elapsed) / float64(n)
	if r.InputBytes > 0 {
		v := float64(r.Elapsed) / float64(r.InputBytes)
		r.NSByte = &v
	}
	if r.Used != nil && *r.Used > 0 {
		v := r.Full / *r.Used
		r.PerCPU = &v
	}
}
