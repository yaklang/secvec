// Command coraza is a single-worker, offline inbound reference for B12.
// It consumes exactly one HTTP request per binary frame. It has no listener,
// target URL, HTTP client, proxy, rule overrides or access to live traffic.
package main

import (
	"bufio"
	"bytes"
	"fmt"
	"net/http"
	"slices"
	"strings"

	crs "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// Keep the distribution's 12.5 MiB body limit. Retain bodies in memory
// until transaction close to avoid copying fixture bytes into temp files.
const bodyLimit = 13107200

const (
	issueRequest uint32 = 1 << iota
	issueLength
	issueBodyRead
	issueBodyLimit
	issueBodyProcessor
	issueContentEncoding
	issueTrailer
	issueEarly
	issueClose
	issueMissingHost
)

var names = [...]string{
	"request_parser", "trailing_or_unframed_bytes", "body_read", "body_limit", "body_processor",
	"unhandled_content_coding", "uninspected_trailers", "body_not_scanned", "transaction_cleanup", "missing_host",
}

type result struct {
	Attribution map[int]string `json:"attribution,omitempty"`
	ID          uint32         `json:"id"`
	Y           byte           `json:"y"`
	Bytes       int            `json:"bytes"`
	EntityBytes int            `json:"entity_bytes_read"`
	Alert       bool           `json:"alert"`
	Review      bool           `json:"review"`
	Incomplete  bool           `json:"incomplete"`
	Issues      uint32         `json:"issues"`
	Protocol    bool           `json:"protocol_anomaly"`
	Policy      int            `json:"policy_violation"`
	Block       bool           `json:"interrupted"`
	Rule        int            `json:"interrupt_rule"`
	AttackRule  int            `json:"attack_rule"`
	Latency     int64          `json:"ns"`
}

type worker struct {
	attribution bool
	waf         coraza.WAF
	input       bytes.Reader
	reader      *bufio.Reader
	keys        []string
}

func newWorker(pl int) (*worker, error) {
	if pl < 1 || pl > 4 {
		return nil, fmt.Errorf("paranoia level must be 1..4")
	}
	config := fmt.Sprintf(`Include @coraza.conf-recommended
SecRuleEngine On
SecAuditEngine Off
SecRequestBodyAccess On
SecRequestBodyLimit %d
SecRequestBodyInMemoryLimit %d
SecRequestBodyLimitAction Reject
Include @crs-setup.conf.example
SecAction "id:800001,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=%d,setvar:tx.detection_paranoia_level=%d,setvar:tx.inbound_anomaly_score_threshold=5"
Include @owasp_crs/*.conf`, bodyLimit, bodyLimit, pl, pl)
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(crs.FS).WithDirectives(config))
	if err != nil {
		return nil, err
	}
	return &worker{waf: waf, reader: bufio.NewReader(nil)}, nil
}

// Keep the native disruptive action separate from the observable attack
// family. A method-policy or parser rejection alone is not attack recall.
func (r *result) matched(id int) {
	switch {
	case id == 200002 || id == 200003:
		r.Issues |= issueBodyProcessor
		r.Protocol = true
	case id%1000 < 100:
		// CRS phase gates such as 931013 do not identify an attack.
		return
	case id == 911100 || id == 920420 || id == 920430 || id == 920440 || id == 920450 || id == 920451 || id == 920480:
		if r.Policy == 0 {
			r.Policy = id
		}
	case id >= 920100 && id < 921000:
		r.Protocol = true
	case id >= 913100 && id < 914000 || id >= 921100 && id < 923000 || id >= 930100 && id < 945000:
		if r.AttackRule == 0 {
			r.AttackRule = id
		}
	}
}

// Collect only the static CRS variable class. Never extract the matched
// key, matched value, message or log data.
func (r *result) attribute(m types.MatchedRule) {
	id := m.Rule().ID()
	if id < 930100 || id >= 945000 {
		return
	}
	for _, d := range m.MatchedDatas() {
		var kind string
		switch d.Variable() {
		case variables.ArgsNames, variables.ArgsGetNames, variables.ArgsPostNames, variables.RequestCookiesNames:
			kind = "name"
		case variables.Args, variables.ArgsGet, variables.ArgsPost, variables.RequestCookies:
			kind = "value"
		default:
			kind = "other"
		}
		if r.Attribution == nil {
			r.Attribution = make(map[int]string)
		}
		// Rule chains may also report transaction variables or header
		// preconditions. These do not determine the carrier component.
		old := r.Attribution[id]
		if old != "" && kind == "other" {
			continue
		}
		if old != "" && old != "other" && old != kind {
			kind = "mixed"
		}
		r.Attribution[id] = kind
	}
}

func (w *worker) inspect(ex row) (res result) {
	res.ID, res.Y, res.Bytes = ex.id, ex.y, len(ex.data)
	defer func() {
		res.Alert = res.Block && res.AttackRule != 0
		res.Incomplete = res.Issues != 0
		res.Review = res.Incomplete && !res.Block
		if !res.Block {
			res.Policy = 0
		}
	}()
	w.input.Reset(ex.data)
	w.reader.Reset(&w.input)
	req, err := http.ReadRequest(w.reader)
	if err != nil {
		res.Protocol, res.Issues = true, issueRequest
		return
	}
	defer req.Body.Close()
	if req.Host == "" && req.ProtoAtLeast(1, 1) {
		res.Protocol = true
		res.Issues |= issueMissingHost
	}
	tx := w.waf.NewTransaction()
	defer func() {
		if tx.Close() != nil {
			res.Issues |= issueClose
		}
	}()
	// Fixed documentation addresses replace the unavailable connection metadata.
	tx.ProcessConnection("192.0.2.17", 40404, "192.0.2.22", 8080)
	tx.ProcessURI(req.RequestURI, req.Method, req.Proto)
	// net/http canonicalizes keys, with values kept in source order per key.
	// Sort keys to prevent map iteration order affecting rule attribution.
	w.keys = w.keys[:0]
	for key := range req.Header {
		w.keys = append(w.keys, key)
	}
	slices.Sort(w.keys)
	for _, k := range w.keys {
		for _, v := range req.Header[k] {
			tx.AddRequestHeader(k, v)
			if k == "Content-Encoding" && v != "" && !strings.EqualFold(v, "identity") {
				res.Issues |= issueContentEncoding
			}
		}
	}
	clear(w.keys)
	if req.Host != "" {
		tx.AddRequestHeader("Host", req.Host)
		tx.SetServerName(req.Host)
	}
	for _, v := range req.TransferEncoding {
		tx.AddRequestHeader("Transfer-Encoding", v)
	}
	var it *types.Interruption
	it = tx.ProcessRequestHeaders()
	if req.Body != http.NoBody {
		if it != nil || !tx.IsRequestBodyAccessible() {
			res.Issues |= issueEarly
		} else {
			it, res.EntityBytes, err = tx.ReadRequestBodyFrom(req.Body)
			if err != nil {
				res.Issues |= issueBodyRead
				res.Protocol = true
			}
			if it != nil && it.Status == http.StatusRequestEntityTooLarge {
				res.Issues |= issueBodyLimit
			}
		}
	}
	if it == nil && err == nil {
		it, err = tx.ProcessRequestBody()
		if err != nil {
			res.Issues |= issueBodyProcessor
		}
	}
	if w.input.Len()+w.reader.Buffered() != 0 && res.Issues&(issueEarly|issueBodyLimit) == 0 {
		res.Issues |= issueLength
		res.Protocol = true
	}
	if len(req.Trailer) > 0 {
		res.Issues |= issueTrailer
	}
	if it != nil {
		res.Block, res.Rule = true, it.RuleID
	}
	for _, match := range tx.MatchedRules() {
		res.matched(match.Rule().ID())
		if w.attribution {
			res.attribute(match)
		}
	}
	return
}
