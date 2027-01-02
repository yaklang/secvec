//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"encoding/binary"
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
	"strings"
	"testing"
)

func TestIslandWhiteBoxDiagModesAndZeroAllocHotPath(t *testing.T) {
	// Mode 1: Single-sample Payload & HTTP FN/FP diagnosis
	repAtk, err := secvec.DiagnosePayloadIslands([]byte("1' OR 1=1--"), morpheme.ModeQuery, "sqli")
	if err != nil || !repAtk.ReactiveAlert || repAtk.FNBucket != secvec.FNTriageAligned || repAtk.DarkLampMask != 0 {
		t.Fatalf("unexpected attack payload diag: err=%v rep=%+v", err, repAtk)
	}

	rawBenignHTTP := []byte("GET /prints?page=2&meta=%7B%22view%22%3A%22grid%22%2C%22count%22%3A12%7D HTTP/1.1\r\nHost: shop.example\r\nCookie: OptanonConsent=isGpcEnabled=0&datestamp=Wed+Dec+25+2026+10:20:30+GMT+0500+(Pakistan+Standard+Time)\r\n\r\n")
	repBen, err := secvec.DiagnoseHTTPIslands(rawBenignHTTP, "benign")
	if err != nil || repBen.ReactiveAlert || repBen.FPBucket != secvec.FPTriageAligned || repBen.DarkLampMask != 0 {
		t.Fatalf("unexpected benign HTTP diag: err=%v rep=%+v", err, repBen)
	}

	rawAtkHTTP := []byte("POST /api/login HTTP/1.1\r\nHost: app.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 27\r\n\r\nuser=admin%27+OR+%271%27%3D%271")
	repHTTPAtk, err := secvec.DiagnoseHTTPIslands(rawAtkHTTP, "sqli")
	if err != nil || !repHTTPAtk.ReactiveAlert || repHTTPAtk.FNBucket != secvec.FNTriageAligned {
		t.Fatalf("unexpected attack HTTP diag: err=%v rep=%+v", err, repHTTPAtk)
	}
	if md := repHTTPAtk.FormatMarkdown(); !strings.Contains(md, "LampSQLPredicate") {
		t.Fatalf("markdown missing LampSQLPredicate:\n%s", md)
	}

	// Mode 3: Batch framed corpus profiler + ForceAllLampsLit differential oracle
	var framedBuf bytes.Buffer
	writeFrame := func(id uint32, label byte, req []byte) {
		var h [9]byte
		binary.BigEndian.PutUint32(h[:4], id)
		h[4] = label
		binary.BigEndian.PutUint32(h[5:], uint32(len(req)))
		framedBuf.Write(h[:])
		framedBuf.Write(req)
	}
	writeFrame(1, 0, rawBenignHTTP)
	writeFrame(2, 1, rawAtkHTTP)
	prof, err := secvec.ProfileHTTPIslandCorpus(&framedBuf, "framed", true, true)
	if err != nil || prof.DarkLampBugs != 0 || prof.Funnel.TotalRequests != 2 {
		t.Fatalf("batch corpus profile failed: err=%v prof=%+v", err, prof)
	}

	// Production hot-path zero-overhead check (w.islandDiag == nil)
	det, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	if _, err := det.DetectInto(rawBenignHTTP, cfg, nil, &w); err != nil {
		t.Fatal(err)
	}
	allocs := testing.AllocsPerRun(100, func() {
		_, _ = det.DetectInto(rawBenignHTTP, cfg, nil, &w)
	})
	if allocs > 0 {
		t.Fatalf("production hot path allocated %.2f allocs/op, want 0", allocs)
	}
}
