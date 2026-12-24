//go:build minirehs_regions

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/yaklang/secvec"
)

func TestFullReplayPreservesBytesAndGroups(t *testing.T) {
	dir := t.TempDir()
	var records []byte
	group := crossModeGroup{Members: map[string]string{}}
	for _, mode := range []string{"payload", "http", "form", "json", "query"} {
		raw, err := secvec.FrameModeBytes(mode, map[string]string{"payload": "1", "http": "GET /?a=1 HTTP/1.1\r\nHost: example.test\r\n\r\n", "query": "a=1", "form": "a=1", "json": "{\"a\":1}"}[mode])
		if err != nil {
			t.Fatal(err)
		}
		// The display string is intentionally unrelated. Only raw bytes
		// matching the digest can be evaluated.
		row := map[string]string{"sample_id": mode, "mode": mode, "input": "display only", "slice": "malicious_cmdi", "raw_b64": base64.StdEncoding.EncodeToString(raw), "raw_sha256": fmt.Sprintf("%x", sha256.Sum256(raw))}
		b, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		records = append(append(records, b...), '\n')
		group.Members[mode] = mode
	}
	recordPath := filepath.Join(dir, "records.jsonl")
	write := func(name string, p []byte) {
		t.Helper()
		if err := os.WriteFile(name, p, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(recordPath, records)
	b, err := json.Marshal(group)
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(dir, "cross_mode_groups.jsonl"), append(b, []byte("\n{\"members\":{\"payload\":\"payload\",\"query\":\"query\"}}\n")...))
	recs, groups, err := loadReplayPanel(dir, 1)
	if err != nil || len(recs) != 5 || len(groups) != 2 || string(recs[0].FramedRaw) != "1" {
		t.Fatalf("replay failed: %v", err)
	}
	e, err := secvec.NewExperimentalMorphemeEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	a := evaluateDatasetB0ToB6(e, "counts", "fixture labels", recs, groups).Tiers[0]
	if a.FiveModeGroups != 1 || a.FiveModeAttackGroups != 1 || a.FiveModeAttackAllMiss != 1 || a.ShadowAttackN != 4 ||
		a.MaliciousN != 5 || a.TP != 0 || a.CrossModeConsistentRatio != 1 {
		t.Fatalf("bad five-mode denominator: %+v", a)
	}
	var bad map[string]string
	if err := json.Unmarshal(records[:bytes.IndexByte(records, '\n')], &bad); err != nil {
		t.Fatal(err)
	}
	bad["raw_sha256"] = "invalid"
	b, err = json.Marshal(bad)
	if err != nil {
		t.Fatal(err)
	}
	write(recordPath, b)
	if _, _, err = loadReplayPanel(dir, 1); err == nil {
		t.Fatal("accepted corrupted input")
	}
}

func TestGeneralizationReportsOnlyMeasuredBaselines(t *testing.T) {
	eng, err := secvec.NewExperimentalMorphemeEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	axes := run12GeneralizationSuite(eng)
	if len(axes) != 12 {
		t.Fatalf("got %d axes", len(axes))
	}
	for i, a := range axes {
		if a.Cases == 0 {
			t.Fatalf("empty axis %s", a.Axis)
		}
		switch i + 1 {
		case 6, 12:
			if a.B0Score != nil || a.B5Score != 1 || a.B6Score != 1 {
				t.Errorf("kernel-only invariant %+v", a)
			}
		default:
			if a.B0Score == nil || *a.B0Score < 0 || *a.B0Score > 1 {
				t.Errorf("missing detector measurement %+v", a)
			}
		}
	}
}
