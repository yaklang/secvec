//go:build secvec_training && minirehs_regions

package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func framed(w ...string) *bytes.Buffer {
	var in bytes.Buffer
	for i, s := range w {
		var h [9]byte
		h[4] = byte(i % 2)
		binary.BigEndian.PutUint32(h[5:], uint32(len(s)))
		in.Write(h[:])
		in.WriteString(s)
	}
	return &in
}

func readSet(t *testing.T, b io.Reader, x any) {
	t.Helper()
	if err := binary.Read(b, binary.LittleEndian, x); err != nil {
		t.Fatal(err)
	}
}

func TestSetSchemaAndLabels(t *testing.T) {
	const content = "GET /?q=select%20name%20from%20catalog&n=2 HTTP/1.1\r\n\r\n"
	const empty = "GET / HTTP/1.1\r\n\r\n"
	for _, inner := range []ragel.SyntaxLanguage{0, ragel.SyntaxAll} {
		for _, seq := range []bool{false, true} {
			var old, buf bytes.Buffer
			if err := export("http", "all", inner, seq, framed(content, content, empty), &old); err != nil {
				t.Fatal(err)
			}
			if err := exportSet("http", "all", inner, seq, setOptions{size: 4}, framed(content, content, empty), &buf); err != nil {
				t.Fatal(err)
			}
			if string(buf.Next(8)) != "SVSK0001" {
				t.Fatal("wrong set schema")
			}
			old.Next(8)
			var h setHeader
			readSet(t, &buf, &h)
			prefix, flags := uint32(2624), uint32(0)
			if inner != 0 {
				prefix += 384
				flags |= setInner
			}
			if seq {
				prefix += 1152
				flags |= setSequence
			}
			if h != (setHeader{4, flags, prefix, 2112}) || binary.Size(setCounts{}) != 24 {
				t.Fatal("incompatible column layout", h)
			}
			n := int(prefix) + 24 + 4*2112
			if buf.Len() != n*3 || !bytes.Equal(buf.Bytes()[:n], buf.Bytes()[n:2*n]) {
				t.Fatal("length or outcome leakage")
			}
			for i := 0; i < 3; i++ {
				if !bytes.Equal(old.Next(int(prefix)), buf.Next(int(prefix))) {
					t.Fatal("request prefix drift")
				}
				var c setCounts
				var slots [4]fieldSlot
				readSet(t, &buf, &c)
				readSet(t, &buf, &slots)
				if i == 2 {
					if c != (setCounts{}) || slots != ([4]fieldSlot{}) {
						t.Fatal("stale fields")
					}
					continue
				}
				if c.Selected != 2 || c.Written != 2 || slots[2] != (fieldSlot{}) || slots[3] != (fieldSlot{}) {
					t.Fatal("padding", c)
				}
				for _, s := range slots[:2] {
					if s.Location != 2 || s.Component != 1 || s.Flags&slotPresent == 0 || s.Index > 1 || s.Param[secvec.DimHTTPParamQuery] != 1 {
						t.Fatal("query slot", s.Index, s.Flags)
					}
					if s.Index == 0 {
						want := uint32(slotStructure | slotNormalized)
						if s.Flags&want != want || s.NormalizedBytes != uint32(len("select name from catalog")) || s.Structure[0] != 1 || s.Normalized[0] == 0 {
							t.Error("query views", s.Flags, s.NormalizedBytes)
						}
						if (s.Sequence[92] == 1) != seq {
							t.Error("sequence availability")
						}
					} else if s.Bytes != 1 || s.Flags&slotScalar == 0 || s.Structure != (secvec.StructuralVector{}) {
						t.Error("scalar views", s.Flags)
					}
				}
			}
			if old.Len() != 0 || buf.Len() != 0 {
				t.Fatal("trailing data")
			}
		}
	}
}

func TestSetSelectionAndDuplicates(t *testing.T) {
	const pair = "GET / HTTP/1.1\r\nCookie: ProductSKU9=on\r\n\r\n"
	const twice = "GET /?key=a&key=b&key=c HTTP/1.1\r\n\r\n"
	for _, tc := range []struct {
		raw            string
		width          int
		fixed          bool
		selected, drop int
	}{
		{pair, 1, false, 2, 0},
		{pair, 2, false, 2, 0},
		{pair, 1, true, 1, 1},
		{twice, 3, true, 3, 0},
		{twice, 1, true, 1, 2},
	} {
		var buf bytes.Buffer
		if err := exportSet("http", "all", 0, false, setOptions{size: tc.width, fixed: tc.fixed}, framed(tc.raw), &buf); err != nil {
			t.Fatal(err)
		}
		buf.Next(8)
		var h setHeader
		var c setCounts
		readSet(t, &buf, &h)
		buf.Next(int(h.PrefixBytes))
		readSet(t, &buf, &c)
		if (h.Options&setFixed != 0) != tc.fixed || int(c.Selected) != tc.selected || int(c.Written) != min(tc.width, tc.selected) || int(c.Deselected) != tc.drop {
			t.Fatal(tc, h, c)
		}
		seen := map[uint32]bool{}
		for j := 0; j < tc.width; j++ {
			var s fieldSlot
			readSet(t, &buf, &s)
			if seen[s.Index] {
				t.Fatal("duplicate selection")
			}
			seen[s.Index] = true
			if tc.raw == pair {
				if s.Location != 5 || s.Component != uint8(j+1) || (s.Flags&slotIdentifier != 0) != (j == 1) {
					t.Fatal("name/value mismatch", s.Location, s.Component, s.Flags)
				}
			} else if s.Occurrence != s.Index || s.Index >= 3 {
				t.Fatal("duplicate key join", s.Index, s.Occurrence)
			}
		}
	}
}

func TestRejectInvalidSets(t *testing.T) {
	for _, tc := range []struct {
		mode   string
		option setOptions
	}{
		{"payload", setOptions{size: 1}}, {"http", setOptions{size: -1}},
		{"http", setOptions{fixed: true}}, {"http", setOptions{size: 1 << 30}},
		{"http", setOptions{footprint: true}},
		{"http", setOptions{fieldProfile: true}}, {"payload", setOptions{fieldProfile: true}},
	} {
		var out bytes.Buffer
		if err := exportSet(tc.mode, "all", 0, false, tc.option, framed(), &out); err == nil || out.Len() != 0 {
			t.Fatal("invalid input accepted", tc)
		}
	}
}

func TestFieldProfileSuffix(t *testing.T) {
	const raw = "GET /?q=select%20title%20from%20books HTTP/1.1\r\n\r\n"
	for _, spatial := range []bool{false, true} {
		for _, seq := range []bool{false, true} {
			var src, dst bytes.Buffer
			o := setOptions{size: 3, footprint: spatial}
			if err := exportSet("http", "all", 0, seq, o, framed(raw), &src); err != nil {
				t.Fatal(err)
			}
			o.fieldProfile = true
			if err := exportSet("http", "all", 0, seq, o, framed(raw), &dst); err != nil {
				t.Fatal(err)
			}
			if string(src.Next(8)) != "SVSK0001" || string(dst.Next(8)) != "SVSK0001" {
				t.Fatal("changed set format")
			}
			var prev, next setHeader
			readSet(t, &src, &prev)
			readSet(t, &dst, &next)
			want := prev
			want.SlotBytes += 388
			want.Options |= 16
			n := int(prev.PrefixBytes) + 24
			if next != want || !bytes.Equal(src.Next(n), dst.Next(n)) {
				t.Fatal("changed prefix or invalid header", prev, next)
			}
			for i := 0; i < o.size; i++ {
				n := int(prev.SlotBytes)
				if !bytes.Equal(src.Next(n), dst.Next(n)) {
					t.Fatal("slot drift", i)
				}
				var p fieldProfile
				readSet(t, &dst, &p)
				if i == 0 {
					if p.Encoding != uint32(ragel.FieldPercent) || !p.Vector.Complete() || p.Vector.HasSequence() != seq || p.Vector[80] != 1 || p.Vector[14] != 0 || p.Vector[6] != 3.0/23 {
						t.Fatal("profile", p)
					}
				} else if p != (fieldProfile{}) {
					t.Fatal("nonzero padding", i)
				}
			}
			if src.Len()+dst.Len() != 0 {
				t.Fatal("wrong length")
			}
		}
	}
}

func TestFootprintSuffix(t *testing.T) {
	const sql = "select title from books"
	for _, seq := range []bool{true, false} {
		for _, inner := range []ragel.SyntaxLanguage{0, ragel.SyntaxAll} {
			var old, next bytes.Buffer
			if err := export("payload", "all", inner, seq, framed(sql, ""), &old); err != nil {
				t.Fatal(err)
			}
			if err := exportSet("payload", "all", inner, seq, setOptions{footprint: true}, framed(sql, ""), &next); err != nil {
				t.Fatal(err)
			}
			magic := old.Next(8)
			magic[7] += 4
			if !bytes.Equal(magic, next.Next(8)) {
				t.Fatal("magic")
			}
			n := old.Len() / 2
			for j := 0; j < 2; j++ {
				if !bytes.Equal(old.Next(n), next.Next(n)) {
					t.Fatal("prefix drift")
				}
				var p payloadFootprint
				readSet(t, &next, &p)
				if p.Winner != p.Peak || (p.Winner[16] > 0) != (j == 0) {
					t.Fatal("missing or stale footprint")
				}
			}
			if next.Len() != 0 {
				t.Fatal("unexpected suffix")
			}
		}
	}
	var buf bytes.Buffer
	if err := exportSet("http", "all", 0, false, setOptions{size: 2, footprint: true}, framed("GET /?text=select%20title%20from%20books HTTP/1.1\r\n\r\n"), &buf); err != nil {
		t.Fatal(err)
	}
	buf.Next(8)
	var h setHeader
	readSet(t, &buf, &h)
	if h.Options != setFootprint || h.SlotBytes != 2816 {
		t.Fatal(h)
	}
	buf.Next(int(h.PrefixBytes) + 24)
	for j := 0; j < 2; j++ {
		var s fieldSlot
		var v secvec.FootprintVector
		readSet(t, &buf, &s)
		readSet(t, &buf, &v)
		if j == 0 && (v[0] == 0 || v[32] == 0 || v[48] == 0 || v[128] == 0 || v[129] != 1 || v[130] != 1) || j == 1 && (s != (fieldSlot{}) || v != (secvec.FootprintVector{})) {
			t.Fatal("slot suffix", j)
		}
	}
	if buf.Len() != 0 {
		t.Fatal("trailing data")
	}
}
