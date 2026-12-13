//go:build secvec_training && minirehs_regions

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

func TestExportJoins(t *testing.T) {
	if binary.Size(payloadRow{}) != 1600 || binary.Size(httpRow{}) != 2624 {
		t.Fatal("incompatible record layout")
	}
	for _, tc := range []struct {
		mode, raw, magic, structure string
	}{
		{"payload", "select name from catalog", "SVSP0001", "all"},
		{"payload", "", "SVSP0001", "all"},
		{"http", "GET /?n=select%20items%20from%20catalog HTTP/1.1\r\n\r\n", "SVSH0001", "all"},
		{"http", "GET /?n=select%20items%20from%20catalog HTTP/1.1\r\n\r\n", "SVSH0001", "adaptive"},
		{"http", "GET /?a=1 HTTP/1.1\r\n\r\n", "SVSH0001", "selected"},
	} {
		var in, out bytes.Buffer
		for i := 0; i < 2; i++ {
			var header [9]byte
			binary.BigEndian.PutUint32(header[:], 27)
			header[4] = byte(i)
			binary.BigEndian.PutUint32(header[5:], uint32(len(tc.raw)))
			in.Write(header[:])
			in.WriteString(tc.raw)
		}
		if err := run(tc.mode, tc.structure, &in, &out); err != nil {
			t.Fatal(err)
		}
		magic := string(out.Next(8))
		rows := out.Bytes()
		if magic != tc.magic || len(rows) == 0 || !bytes.Equal(rows[:len(rows)/2], rows[len(rows)/2:]) {
			t.Fatal("wire format or label leakage")
		}
		var m metadata
		if tc.mode == "payload" {
			var p payloadRow
			if err := binary.Read(&out, binary.LittleEndian, &p); err != nil {
				t.Fatal(err)
			}
			m = p.Meta
			if tc.raw != "" && (p.Winner.Structure[0] != 1 || p.Peak != p.Winner.Structure) {
				t.Fatal("missing SQL projection")
			}
			if tc.raw == "" && (m.Flags&4 == 0 || m.Index != ^uint32(0)) {
				t.Fatal("empty record")
			}
		} else {
			var p httpRow
			if err := binary.Read(&out, binary.LittleEndian, &p); err != nil {
				t.Fatal(err)
			}
			m = p.Meta
			if tc.structure != "selected" && (m.Observed != 1 || m.Retained != 1 || p.Peak[0] != 1 || p.Structure[0] != 1 || p.First[0] != 1) {
				t.Fatalf("missing field %+v", m)
			}
		}
		if out.Len()*2 != len(rows) || m.ID != 27 || m.SHA256 != sha256.Sum256([]byte(tc.raw)) || int(m.Bytes) != len(tc.raw) {
			t.Fatal("join metadata")
		}
	}
}
func TestExportErrors(t *testing.T) {
	var out bytes.Buffer
	if run("payload", "selected", bytes.NewReader(nil), &out) == nil ||
		run("http", "invalid", bytes.NewReader(nil), &out) == nil ||
		run("other", "all", bytes.NewReader(nil), &out) == nil ||
		run("payload", "all", bytes.NewReader([]byte{0, 1}), &out) == nil {
		t.Fatal("unrejected input")
	}
}
