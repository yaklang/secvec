//go:build minirehs_regions && secvec_training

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

func TestExport(t *testing.T) {
	for _, mode := range []string{"http", "payload"} {
		var b bytes.Buffer
		for i := 0; i < 2; i++ {
			raw := []byte("GET /help?q=example HTTP/1.1\r\nHost: demo.invalid\r\n\r\n")
			b.Write([]byte{0, 0, 0, 7, byte(i), 0, 0, 0, byte(len(raw))})
			b.Write(raw)
		}
		p := filepath.Join(t.TempDir(), "new")
		if err := export(bytes.NewReader(b.Bytes()), p, mode, ""); err != nil {
			t.Fatal(err)
		}
		if err := export(&b, p, mode, ""); err == nil {
			t.Fatal("overwrote existing audit")
		}
		var m manifest
		raw, err := os.ReadFile(filepath.Join(p, "manifest.json"))
		if err != nil || json.Unmarshal(raw, &m) != nil || m.Stages["index"].Rows != 2 {
			t.Fatal("bad receipt")
		}
		for k, m := range m.Stages {
			buf, err := os.ReadFile(filepath.Join(p, k+".bin"))
			size := 24 + 4*m.Width
			h := sha256.Sum256(buf)
			if err != nil || int64(len(buf)) != int64(size)*m.Rows || hex.EncodeToString(h[:]) != m.SHA {
				t.Fatal("invalid stage", k)
			}
			for len(buf) > 0 {
				y := byte(255)
				if k == "index" {
					y = byte(binary.LittleEndian.Uint32(buf))
				}
				if buf[18] != y || binary.LittleEndian.Uint32(buf[4:]) != 7 {
					t.Fatal("label leak or wrong ID")
				}
				buf = buf[size:]
			}
		}
	}
}

func TestRejectPartialStream(t *testing.T) {
	p := filepath.Join(t.TempDir(), "new")
	if err := export(bytes.NewReader([]byte{1, 2}), p, "payload", ""); err == nil {
		t.Fatal("accepted partial frame")
	}
	if _, err := os.Stat(filepath.Join(p, "manifest.json")); !os.IsNotExist(err) {
		t.Fatal("exported partial manifest")
	}
}
