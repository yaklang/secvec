package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yaklang/secvec/triage"
)

func TestCLIFlexJSONLLoaderAndRenderers(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "mixed_cases.jsonl")
	rawHTTP := "GET /search?q=hello HTTP/1.1\r\nHost: example.test\r\n\r\n"
	lines := []string{
		`{"id":"user-1","mode":"query","expected":"attack","input":"1%c2%85OR%c2%851=1"}`,
		`{"sample_id":"corpus-2","mode":"payload","slice":"malicious_cmdi","category":"cmdi","input":"whoami"}`,
		`{"sample_id":"corpus-3","mode":"http","expected":"benign","raw_b64":"` + base64.StdEncoding.EncodeToString([]byte(rawHTTP)) + `"}`,
	}
	if err := os.WriteFile(tmp, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatalf("write temp jsonl: %v", err)
	}

	cases, err := triage.LoadJSONLCases(tmp, 0, 1)
	if err != nil {
		t.Fatalf("LoadJSONLCases: %v", err)
	}
	if len(cases) != 3 {
		t.Fatalf("expected 3 cases, got %d", len(cases))
	}

	eng, err := triage.DefaultEngine()
	if err != nil {
		t.Fatalf("DefaultEngine: %v", err)
	}
	batchRep := eng.DiagnoseBatch(cases, triage.DefaultBatchOptions())
	if batchRep.TotalCases != 3 || batchRep.ClusterCount < 1 {
		t.Fatalf("unexpected batch diagnosis summary: %+v", batchRep)
	}

	var humanBuf bytes.Buffer
	triage.RenderBatchReport(&humanBuf, batchRep, true)
	if !strings.Contains(humanBuf.String(), "Prioritized Root-Cause Clusters") ||
		!strings.Contains(humanBuf.String(), "EARLIEST DIVERGENCE") {
		t.Fatalf("missing expected headers in human batch output:\n%s", humanBuf.String())
	}

	var jsonBuf bytes.Buffer
	writeJSON(&jsonBuf, batchRep)
	var decoded triage.BatchDiagnosisReport
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if decoded.TotalCases != 3 {
		t.Fatalf("decoded JSON TotalCases=%d, want 3", decoded.TotalCases)
	}
}

func TestCapturedWireOverridesDisplayText(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wire.jsonl")
	wire := "GET /?q=hello HTTP/1.1\r\nHost: example.test\r\n\r\n"
	line := `{"mode":"query","input":"hello","raw_b64":"` + base64.StdEncoding.EncodeToString([]byte(wire)) + `"}`
	if err := os.WriteFile(path, []byte(line), 0600); err != nil {
		t.Fatal(err)
	}
	cases, err := triage.LoadJSONLCases(path, 0, 1)
	if err != nil || len(cases) != 1 || cases[0].Input != wire || cases[0].Mode != "http" {
		t.Fatalf("captured request lost: %v, %v", cases, err)
	}
}
