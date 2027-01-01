//go:build secvec_accuracy_wip

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestRankedBench(t *testing.T) {
	data := corpus("private example", "", "a+b")
	o := options{dim: 128, runs: 2, records: 3, budget: 256, limit: 128, result: true}
	run := func() (r report, err error) {
		var dst bytes.Buffer
		if err = benchmark(o, bytes.NewReader(data), &dst); err != nil {
			return
		}
		if bytes.Contains(dst.Bytes(), []byte("private")) {
			t.Fatal("included private input")
		}
		err = json.NewDecoder(&dst).Decode(&r)
		return
	}
	a, err := run()
	if err != nil || a.Source != "payload_evidence" || a.ModelSHA != "" {
		t.Fatal(a, err)
	}
	p := filepath.Join(t.TempDir(), "example.rank")
	o.rankModel, o.result = p, false
	if _, err = run(); err == nil {
		t.Fatal("accepted missing model")
	}
	for _, magic := range []string{"", "bad", "SVVRNK01", "SVSEMR01", "SVPRNK01"} {
		if err = os.WriteFile(p, []byte(magic), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err = run(); err == nil {
			t.Fatalf("accepted invalid model %q", magic)
		}
	}
	b := binary.LittleEndian.AppendUint16([]byte("SVPRNK01"), 184)
	b = binary.LittleEndian.AppendUint16(b, 1)
	b = append(b, make([]byte, 32)...)
	b = append(b, 1, 255, 0, 0)
	b = binary.LittleEndian.AppendUint64(b, 0)
	h := sha256.Sum256(b)
	b = append(b, h[:]...)
	if err = os.WriteFile(p, b, 0600); err != nil {
		t.Fatal(err)
	}
	h = sha256.Sum256(b)
	z, err := run()
	if err != nil || z.ModelSHA != hex.EncodeToString(h[:]) || z.Source != "payload_ranking" || z.SHA256 != a.SHA256 || z.Alert != a.Alert || z.Review != a.Review || z.Complete != a.Complete || z.Incomplete != a.Incomplete {
		t.Fatal(z, err)
	}
}
