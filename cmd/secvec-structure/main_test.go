//go:build secvec_training && minirehs_regions

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net/url"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func run(mode, structure string, inner ragel.SyntaxLanguage, src io.Reader, dst io.Writer) error {
	return export(mode, structure, inner, false, src, dst)
}

func TestExportSequenceSuffix(t *testing.T) {
	const text = "select name from books where year = 2021"
	for _, mode := range []string{"payload", "http"} {
		for _, inner := range []ragel.SyntaxLanguage{0, ragel.SyntaxAll} {
			raw, magic, width, blocks := text, "SVSP0003", 1600, 2
			if mode == "http" {
				raw = "GET /?text=" + url.QueryEscape(text) + " HTTP/1.1\r\n\r\n"
				magic, width, blocks = "SVSH0003", 2624, 3
			}
			if inner != 0 {
				width += blocks * 128
				magic = magic[:4] + "0004"
			}
			var in, old, next bytes.Buffer
			empty := ""
			if mode == "http" {
				empty = "GET / HTTP/1.1\r\n\r\n"
			}
			for _, s := range []string{raw, raw, empty} {
				var h [9]byte
				if in.Len() != 0 {
					h[4] = 1
				}
				binary.BigEndian.PutUint32(h[5:], uint32(len(s)))
				in.Write(h[:])
				in.WriteString(s)
			}
			if err := export(mode, "all", inner, false, bytes.NewReader(in.Bytes()), &old); err != nil {
				t.Fatal(err)
			}
			if err := export(mode, "all", inner, true, &in, &next); err != nil {
				t.Fatal(err)
			}
			old.Next(8)
			if string(next.Next(8)) != magic {
				t.Fatal("schema", mode, inner)
			}
			var first []byte
			for i := 0; i < 3; i++ {
				if !bytes.Equal(old.Next(width), next.Next(width)) {
					t.Fatal("legacy prefix", mode, inner, i)
				}
				b := next.Next(blocks * 384)
				if len(b) != blocks*384 {
					t.Fatal("short sequence")
				}
				switch i {
				case 0:
					first = b
					for j := 0; j < blocks; j++ {
						if binary.LittleEndian.Uint32(b[j*384+92*4:]) != 0x3f800000 {
							t.Fatal("missing observation", mode, inner, j)
						}
					}
				case 1:
					if !bytes.Equal(first, b) {
						t.Fatal("label leakage")
					}
				case 2:
					if !bytes.Equal(b, make([]byte, len(b))) {
						t.Fatal("stale observation")
					}
				}
			}
			if next.Len()+old.Len() != 0 {
				t.Fatal("extra row")
			}
		}
	}
}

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
		if err := run(tc.mode, tc.structure, 0, &in, &out); err != nil {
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
func TestExportInnerSuffix(t *testing.T) {
	const data = `{"name":"SELECT title FROM books"}`
	for _, mode := range []string{"payload", "http"} {
		raw, magic, width, extra := data, "SVSP0002", 1600, 256
		if mode == "http" {
			raw = "GET /?text=" + url.PathEscape(data) + " HTTP/1.1\r\n\r\n"
			magic, width, extra = "SVSH0002", 2624, 384
		}
		var in, base, next bytes.Buffer
		for i := byte(0); i < 2; i++ {
			var h [9]byte
			h[3], h[4] = 17, i
			binary.BigEndian.PutUint32(h[5:], uint32(len(raw)))
			in.Write(h[:])
			in.WriteString(raw)
		}
		if err := run(mode, "all", 0, bytes.NewReader(in.Bytes()), &base); err != nil {
			t.Fatal(err)
		}
		if err := run(mode, "all", ragel.SyntaxAll, &in, &next); err != nil {
			t.Fatal(err)
		}
		base.Next(8)
		if string(next.Next(8)) != magic || next.Len() != 2*(width+extra) {
			t.Fatal("layout", mode)
		}
		var first []byte
		for i := 0; i < 2; i++ {
			if !bytes.Equal(base.Next(width), next.Next(width)) {
				t.Fatal("changed v1 prefix")
			}
			x := next.Next(extra)
			if i == 0 {
				first = x
			} else if !bytes.Equal(x, first) {
				t.Fatal("label-dependent suffix")
			}
			for j := 0; j < len(x); j += 128 {
				if binary.LittleEndian.Uint32(x[j:]) != 0x3f800000 {
					t.Fatal("missing SQL relation", mode, j)
				}
			}
		}
	}
}
func TestExportErrors(t *testing.T) {
	var out bytes.Buffer
	if run("payload", "selected", 0, bytes.NewReader(nil), &out) == nil ||
		run("http", "invalid", 0, bytes.NewReader(nil), &out) == nil ||
		run("other", "all", 0, bytes.NewReader(nil), &out) == nil ||
		run("payload", "all", 0, bytes.NewReader([]byte{0, 1}), &out) == nil {
		t.Fatal("unrejected input")
	}
}
