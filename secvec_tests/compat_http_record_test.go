//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/yaklang/secvec"
)

func exportRecordBytes(b []byte) []byte {
	var out []byte
	for _, c := range b {
		out = utf8.AppendRune(out, rune(c))
	}
	return out
}

func TestRecordProtobufContract(t *testing.T) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	const proto = "Content-Type: application/x-protobuf\r\n"
	const multipart = "Content-Type: multipart/form-data\r\n"
	msg := rpcTestScalar("café")
	body := exportRecordBytes(msg)
	screenBody(t, cfg, w, proto, body, secvec.HTTPRPCFraming)
	screenBody(t, cfg, w, multipart, body, secvec.HTTPMultipartFraming)
	opts := secvec.HTTPFramingOptions{RestoreLatin1Binary: true, ProtobufPart: true}
	w.SetFramingOptions(opts)
	for _, h := range []string{proto, multipart} {
		orig := bytes.Clone(body)
		r := screenBody(t, cfg, w, h, body, 0)
		s := r.Regions.Stats
		if s.RestoredBinaryBytes != len(body) || s.ProtobufPart != (h == multipart) || !s.ProtocolAnomaly() || r.Alert || !bytes.Equal(body, orig) || s.PayloadBytes != len("café") {
			t.Fatal("record coverage", s)
		}
		req := append([]byte("POST / HTTP/1.1\r\n"+h+"\r\n"), body...)
		var m secvec.HTTPSourceMap
		_, _, err = d.DetectSourceTraceInto(req, cfg, nil, w, nil, &m)
		if err != nil || !m.Transcoded || m.EntityBytes != len(msg) || len(m.Fields) != 1 || m.Fields[0].Wire != (secvec.HTTPFieldSpan{}) || m.Fields[0].Entity.Start != 2 {
			t.Fatal("incorrect record source map", err, m)
		}
		wire := opts
		wire.WireMessage = true
		w.SetFramingOptions(wire)
		r, err = d.DetectInto(append([]byte(fmt.Sprintf("POST / HTTP/1.1\r\n%sContent-Length: %d\r\n\r\n", h, len(body))), body...), cfg, nil, w)
		if err != nil || !r.Incomplete || r.Regions.Stats.RestoredBinaryBytes != 0 || r.Regions.Stats.ProtobufPart {
			t.Fatal("wire reinterpreted", err)
		}
		w.SetFramingOptions(opts)
	}
	// Real UTF-8 must remain in its original coordinate system.
	r := screenBody(t, cfg, w, proto, msg, 0)
	if r.Regions.Stats.RestoredBinaryBytes != 0 || r.Regions.Stats.ProtobufPart {
		t.Fatal("valid message rewritten")
	}
	screenBody(t, cfg, w, proto, append(bytes.Clone(body), 0), secvec.HTTPRPCFraming)
	screenBody(t, cfg, w, proto, []byte{10, 1, 0xef, 0xbf, 0xbd}, secvec.HTTPRPCFraming)
	screenBody(t, cfg, w, multipart, []byte("item=blue"), secvec.HTTPMultipartFraming)
	screenBody(t, cfg, w, "Content-Type: multipart/form-data; boundary=other\r\n", body, secvec.HTTPMultipartFraming)
	cfg.MaxDecodeBytes = len(body) - 1
	screenBody(t, cfg, w, proto, body, secvec.HTTPRPCFraming)
}

func TestRecordGzipIntegrity(t *testing.T) {
	_, cfg, w := screenWorker(t)
	const h = "Content-Encoding: gzip\r\nContent-Type: text/plain\r\n"
	zipped := gzipBytesHelper(t, []byte("multilingual order"))
	body := exportRecordBytes(zipped)
	screenBody(t, cfg, w, h, body, secvec.HTTPContentCoding)
	w.SetFramingOptions(secvec.HTTPFramingOptions{RestoreLatin1Binary: true})
	r := screenBody(t, cfg, w, h, body, 0)
	if !r.Regions.Stats.ProtocolAnomaly() || r.Regions.Stats.RestoredBinaryBytes != len(body) || r.Regions.Stats.DecodedBytes != len("multilingual order") {
		t.Fatal("missing export metadata")
	}
	limited := cfg
	limited.MaxDecodeBytes = 128
	large := gzipBytesHelper(t, bytes.Repeat([]byte{'a'}, 4096))
	r = screenBody(t, limited, w, h, exportRecordBytes(large), secvec.HTTPContentCoding|secvec.HTTPBodyDecodeLimit)
	if r.Regions.Stats.RestoredBinaryBytes != 0 || r.Regions.Stats.DecodedBytes != 0 {
		t.Fatal("unverified prefix presented as a recovered stream")
	}
	zipped[len(zipped)-8] ^= 1
	r = screenBody(t, cfg, w, h, exportRecordBytes(zipped), secvec.HTTPContentCoding)
	if r.Regions.Stats.RestoredBinaryBytes != 0 || r.Regions.Stats.DecodedBytes != 0 {
		t.Fatal("bad gzip checksum accepted")
	}
}

func TestRecordPlanIsolation(t *testing.T) {
	c, err := secvec.ReconstructedHTTPConfig(7, 8<<20)
	if err != nil {
		t.Fatal(err)
	}
	p, err := secvec.NewHTTPPlanWithBulkLimit(c, 1)
	if err != nil {
		t.Fatal(err)
	}
	var w secvec.HTTPWorker
	defer w.Close()
	msg := append(rpcTestScalar("café"), rpcTestScalar("check.oastify.com")...)
	for _, b := range [][]byte{exportRecordBytes(msg), msg} {
		raw := append([]byte("POST / HTTP/1.1\r\nContent-Type: multipart/form-data\r\n\r\n"), b...)
		o, err := w.Inspect(context.Background(), p, raw, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete})
		if err != nil || !o.Ran || !o.Alert || o.Stats.Incomplete || !o.Stats.ProtobufPart || o.Stats.InputFields != 2 {
			t.Fatal("lost evidence in the second field", err, o)
		}
		o, err = w.Inspect(context.Background(), p, raw, secvec.HTTPShadowOptions{Input: secvec.HTTPInputUnknown})
		if err != nil || o.Advice.Status&secvec.HTTPStatusUnknownContext == 0 || o.Advice.Action != secvec.HTTPObserve {
			t.Fatal("missing capture contract", err, o)
		}
		o, err = w.Inspect(context.Background(), p, raw, secvec.HTTPShadowOptions{Input: secvec.HTTPInputPartial})
		if err != nil || o.Advice.Action != secvec.HTTPReview || o.Advice.Status&secvec.HTTPStatusIncomplete == 0 {
			t.Fatal("partial input cleared by export recovery", err, o)
		}
	}
	c.Representation = secvec.HTTPWire1
	if _, err = secvec.NewHTTPPlan(c); err == nil {
		t.Fatal("record recovery enabled on a wire plan")
	}
	if _, err = secvec.ReconstructedHTTPConfig(0, 2<<20); err == nil {
		t.Fatal("missing version")
	}
}

// Use the public preset and the same ShadowInto entry point as the replay.
// A syntactically recovered record can still require protocol observation.
func TestRecordShadowCoverage(t *testing.T) {
	c, err := secvec.ReconstructedHTTPConfig(1, 4<<20)
	if err != nil {
		t.Fatal(err)
	}
	const clean = `{"city":"Oslo","item":"book"}`
	const gzip = "Content-Encoding: gzip\r\n"
	cases := []struct {
		name, headers, body string
		issue               secvec.HTTPScanIssue
		observed            bool
	}{
		{"plain", "", clean, 0, false},
		{"stale gzip", gzip, clean, 0, true},
		{"stale deflate", "Content-Encoding: deflate\r\n", clean, 0, true},
		{"stale br", "Content-Encoding: br\r\n", clean, 0, true},
		{"stale coding and broken JSON", gzip, `{"value":}`, secvec.HTTPJSONFraming, false},
		{"broken coding", gzip, "invalid stream", secvec.HTTPContentCoding, false},
		{"adjacent documents", "", clean + clean, 0, true},
		{"bare key and quoted value", "", `{city:'Oslo'}`, 0, true},
		{"base64 JSON", "", base64.StdEncoding.EncodeToString([]byte(clean)), 0, true},
		{"truncated JSON", "", clean[:len(clean)-1], secvec.HTTPJSONFraming, false},
		{"ordinary after recovery", "", clean, 0, false},
	}
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	if err := w.SetByteBudget(c.Budget); err != nil {
		t.Fatal(err)
	}
	opts := secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(fmt.Sprintf("POST / HTTP/1.1\r\nContent-Type: application/json\r\n%sContent-Length: %d\r\n\r\n%s", tc.headers, len(tc.body), tc.body))
			if tc.headers != "" {
				w.SetFramingOptions(secvec.HTTPFramingOptions{WireMessage: true})
				r, s, e := c.Detector.ShadowInto(raw, c.Multi, nil, &w, opts)
				if e != nil || !r.Incomplete || s.Action != secvec.HTTPReview || s.Issues&secvec.HTTPContentCoding == 0 || r.Regions.Stats.DeclaredCodingMismatches != 0 {
					t.Fatalf("wire coding silently recovered: err=%v action=%s issues=%v", e, s.Action, s.Issues)
				}
			}
			w.SetFramingOptions(c.Framing)
			r, s, e := c.Detector.ShadowInto(raw, c.Multi, nil, &w, opts)
			if e != nil || r.Alert || r.Incomplete != (tc.issue != 0) || r.Review != r.Incomplete || r.Regions.VerifiedBusinessRead() == r.Incomplete {
				t.Fatalf("err=%v alert=%t review=%t incomplete=%t issues=%v", e, r.Alert, r.Review, r.Incomplete, s.Issues)
			}
			switch {
			case tc.issue != 0:
				if s.Action != secvec.HTTPReview || s.Issues&tc.issue == 0 || s.Status&secvec.HTTPStatusIncomplete == 0 {
					t.Fatal(s)
				}
			case tc.observed:
				if s.Action != secvec.HTTPObserve || s.Status&secvec.HTTPStatusProtocolError == 0 || s.Issues != 0 || !r.Regions.Stats.ProtocolAnomaly() {
					t.Fatal(s)
				}
			default:
				if s.Action != secvec.HTTPAllow || s.Status != 0 || r.Regions.Stats.ProtocolAnomaly() {
					t.Fatal(s)
				}
			}
		})
	}
}

// A field limit loses input. A selection limit loses eligible candidates
// after scanning. Neither is a complete request, even with a clean tail.
func TestRecordCandidateAndSelectionLimits(t *testing.T) {
	c, err := secvec.ReconstructedHTTPConfig(1, 2<<20)
	if err != nil {
		t.Fatal(err)
	}
	var req strings.Builder
	req.WriteString("GET /items?")
	const fields = 193
	for i := 0; i < fields; i++ {
		if i != 0 {
			req.WriteByte('&')
		}
		fmt.Fprintf(&req, "sku%d=book%d", i, i)
	}
	req.WriteString(" HTTP/1.1\r\n\r\n")
	raw := []byte(req.String())
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	w.SetFramingOptions(c.Framing)
	if err = w.SetByteBudget(c.Budget); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		n, k  int
		issue secvec.HTTPScanIssue
	}{
		{"field capacity", 128, c.Multi.Selection.MaxK, secvec.HTTPFieldLimit},
		{"selection capacity", c.Multi.Limits.MaxRegions, 128, secvec.HTTPSelectionLimit},
		{"record preset", c.Multi.Limits.MaxRegions, c.Multi.Selection.MaxK, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := c.Multi
			cfg.Limits.MaxRegions, cfg.Selection.MaxK, cfg.Selection.ExpandAt = tc.n, tc.k, 0
			r, s, e := c.Detector.ShadowInto(raw, cfg, nil, &w, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete})
			rr := &r.Regions
			if e != nil || s.Issues != tc.issue || rr.CoverageIssues() != tc.issue || rr.VerifiedBusinessRead() != (tc.issue == 0) || r.Incomplete != (tc.issue != 0) || r.Alert {
				t.Fatalf("err=%v action=%s issues=%v fields=%d kept=%d alert=%t", e, s.Action, s.Issues, rr.Stats.InputFields, len(rr.Fields), r.Alert)
			}
			if rr.Stats.VerifiedBusinessRead() != (tc.issue != secvec.HTTPFieldLimit) || rr.SelectionCapped != (tc.issue == secvec.HTTPSelectionLimit) || len(rr.Fields) != min(fields, tc.n, tc.k) {
				t.Fatalf("scan=%t capped=%t omitted=%d kept=%d", rr.Stats.VerifiedBusinessRead(), rr.SelectionCapped, rr.Stats.OmittedFields, len(rr.Fields))
			}
			if tc.issue != 0 && (s.Action != secvec.HTTPReview || s.Status&secvec.HTTPStatusBudgetExceeded == 0) || tc.issue == 0 && s.Action != secvec.HTTPAllow {
				t.Fatal(s)
			}
		})
	}
}

// The original reconstruction regression exposed markup inside a JSON
// string. Decoding must preserve the plain detector's verdict and evidence,
// including its attribution to the second field, not the gzip header.
func TestRecordGzipJSONEvidence(t *testing.T) {
	c, err := secvec.ReconstructedHTTPConfig(1, 4<<20)
	if err != nil {
		t.Fatal(err)
	}
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	w.SetFramingOptions(c.Framing)
	if err = w.SetByteBudget(c.Budget); err != nil {
		t.Fatal(err)
	}
	var m secvec.HTTPSourceMap
	for _, tc := range []struct {
		value string
		alert bool
	}{
		{`<html><head></head><body class=\"schedule\"></body></html>`, false},
		{`<html><head></head><body onload=\"document._x();\"></body></html>`, true},
		{"check.oastify.com", true},
		{"ordinary text", false},
	} {
		body := `{"title":"schedule","preview":"` + tc.value + `"}`
		plain := bulkRequest("application/json", body)
		want, e := c.Detector.DetectInto(plain, c.Multi, nil, &w)
		if e != nil || want.Incomplete || want.Alert != tc.alert {
			t.Fatalf("reference err=%v alert=%v incomplete=%v", e, want.Alert, want.Incomplete)
		}
		z := exportRecordBytes(gzipBytesHelper(t, []byte(body)))
		raw := bulkRequest("application/json\r\nContent-Encoding: gzip", string(z))
		got, fields, e := c.Detector.DetectSourceTraceInto(raw, c.Multi, nil, &w, nil, &m)
		if e != nil || got.Incomplete || got.Alert != want.Alert || got.Review != want.Review || got.Attribution != want.Attribution || got.Evidence != want.Evidence || got.Regions.Stats.RestoredBinaryBytes != len(z) {
			t.Fatalf("decoded verdict changed: err=%v got=%v want=%v issues=%v", e, got.Attribution, want.Attribution, got.Regions.CoverageIssues())
		}
		if !m.Inflated || m.EntityBytes != len(body) || len(fields) != 2 || len(m.Fields) != 2 || fields[1].Name != "preview" || tc.alert && got.Attribution.Index != 1 {
			t.Fatal("lost field attribution", got.Attribution, m)
		}
		offset := m.Fields[1]
		if offset.Wire != (secvec.HTTPFieldSpan{}) || offset.Entity.Start != strings.Index(body, tc.value) || offset.Entity.End != offset.Entity.Start+len(tc.value) {
			t.Fatal("incorrect coordinate system", offset)
		}
	}
}

func TestRecordBudgetAndFraming(t *testing.T) {
	c, err := secvec.ReconstructedHTTPConfig(1, 4<<20)
	if err != nil {
		t.Fatal(err)
	}
	if c.Budget.StandardBytes != 128<<10 || !c.Budget.RecordReserve || c.Multi.Limits.MaxBytes != 2<<20 || c.Multi.MaxDecodeBytes != 2<<20 || c.Multi.Limits.MaxRegions != 16384 || c.Multi.Selection.MaxK != 256 {
		t.Fatal("re-audit resource limits before changing the reconstruction preset")
	}
	// Scale the budgets down. The late field must survive both recovery
	// and a sibling that cannot borrow a scalar-sized allocation.
	c.Budget.StandardBytes = 64
	c.Multi.Limits.MaxBytes, c.Multi.MaxDecodeBytes = 512, 512
	part := strings.Repeat("a", 48)
	for _, tc := range []struct {
		name, first, header string
		issue               secvec.HTTPScanIssue
	}{
		{"fits aggregate", part, "", 0},
		{"scalar too large", part + part, "", secvec.HTTPPayloadLimit},
		{"conflicting lengths", part, "Content-Length: 1\r\n", secvec.HTTPFramingConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := `{"first":"` + tc.first + `","other":"` + part + `","ref":"check.oastify.com"}`
			raw := []byte(fmt.Sprintf("POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: %d\r\n%s\r\n%s", len(body), tc.header, body))
			var w secvec.HTTPRegionWorkspace
			defer w.Close()
			w.SetFramingOptions(c.Framing)
			if err := w.SetByteBudget(c.Budget); err != nil {
				t.Fatal(err)
			}
			r, s, e := c.Detector.ShadowInto(raw, c.Multi, nil, &w, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete})
			if e != nil || r.Incomplete != (tc.issue != 0) || r.Regions.VerifiedBusinessRead() == r.Incomplete || s.Issues&tc.issue != tc.issue || tc.issue != 0 && s.Action != secvec.HTTPReview {
				t.Fatalf("err=%v incomplete=%t issues=%v action=%v", e, r.Incomplete, s.Issues, s.Action)
			}
			if tc.issue != secvec.HTTPFramingConflict && (!r.Alert || r.Evidence.Kind != secvec.HTTPBehaviorCallback || r.Review) {
				t.Fatal("lost sibling evidence", r.Evidence)
			}
		})
	}
}
