package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/yaklang/secvec/triage"
)

func TestCapturedRecordsAgreeWithBatchTriage(t *testing.T) {
	const request = "GET /search?q=blue%20paper HTTP/1.1\r\nHost: catalog.example\r\n\r\n"
	path := filepath.Join(t.TempDir(), "batch.jsonl")
	raw := base64.StdEncoding.EncodeToString([]byte(request))
	lines := "{\"sample_id\":\"wire\",\"mode\":\"query\",\"slice\":\"benign\",\"input\":\"preview only\",\"raw_b64\":\"" + raw + "\"}\n" +
		"{\"id\":\"unlabeled\",\"slice\":\"boundary\"}\n" +
		"{\"mode\":\"payload\",\"input\":\"blue paper\",\"expected\":\"benign\"}\n"
	if err := os.WriteFile(path, []byte(lines), 0600); err != nil {
		t.Fatal(err)
	}
	cases, err := triage.LoadJSONLCases(path, 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) != 2 || cases[0].Mode != "http" || cases[0].Input != request || cases[0].ID != "wire" || cases[1].ID != "line-3" {
		t.Fatal("lost envelope or record identity")
	}
	var buf bytes.Buffer
	if err = runBatchJSONL(path, true, &buf); err != nil {
		t.Fatal(err)
	}
	var batch BatchSummary
	if err = json.Unmarshal(buf.Bytes(), &batch); err != nil {
		t.Fatal(err)
	}
	if batch.Total != len(cases) || len(batch.Reports) != len(cases) {
		t.Fatal("case counts disagree")
	}
	for i, c := range cases {
		r := batch.Reports[i]
		if r.ID != c.ID || r.Expected != c.Expected || r.Morpheme.Mode != c.Mode {
			t.Errorf("case %d: id=%q expected=%q mode=%q", i, r.ID, r.Expected, r.Morpheme.Mode)
		}
	}
}

func TestCapturedBinaryNotReplacedByPreview(t *testing.T) {
	data := []byte{0, 0xff, 0x80, 'a'}
	c, ok, err := triage.DecodeJSONLCase([]byte("{\"raw_b64\":\""+base64.StdEncoding.EncodeToString(data)+"\",\"input\":\"preview\"}"), 1)
	if err != nil || !ok || !bytes.Equal([]byte(c.Input), data) {
		t.Fatal("captured bytes were not preserved")
	}
	if _, _, err := triage.DecodeJSONLCase([]byte("{\"raw_b64\":\"!\",\"input\":\"preview\"}"), 2); err == nil {
		t.Fatal("accepted malformed raw_b64")
	}
}
