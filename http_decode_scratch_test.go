//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/secvec/plans"

	"bytes"
	"compress/flate"
	"compress/zlib"
	"io"
	"testing"
)

// These values can be queued together until the region scan starts. Neither
// the next decoder nor a synthetic key may edit any already borrowed byte.
func TestHTTPBorrowedDecodeSpace(t *testing.T) {
	b := &httpParamBatch{regions: &httpRegionBudget{screen: true, maxBytes: 4096, decodeBytes: 4096}}
	b.init()
	rawName := []byte("Application/Vnd.Example+JSON")
	var control plans.Control
	plans.Media().ReadInto(rawName, control.Folded[:], &control.Media)
	header, _, _ := control.ProjectMedia(rawName, b.allocScratch(control.MediaSpace(len(rawName)))).Values()
	chunks := plans.ReadChunks([]byte("3\r\none\r\n0\r\n\r\n"), 64, &plans.ChunkObserver{Reserve: b.decodeSpace})
	first, ok := chunks.Prefix, chunks.Available && !chunks.Partial
	if !ok || b.stats.Incomplete {
		t.Fatal("chunk framing")
	}
	key := frameTestName(b, "$key")
	norm := plans.CharsetOptions{Screen: true, Limit: 32, Reserve: b.decodeSpace, Transcode: TranscodeHTTPText}.Read([]byte{0xfe, 0xff, 0, 'A', 0x4e, 0x16}, "text/plain")
	dec, changed, issue := norm.Body, norm.Changed, norm.Status
	if !changed || issue != 0 {
		t.Fatal("UTF-16")
	}
	text, left := contractTextFrame(b, []byte("dHdv"), 32)
	if text.issue != 0 || len(left) > 0 {
		t.Fatal("RPC text")
	}
	gz := b.readHTTPGzip(gzipBytesHelper(t, []byte("three")), 32, true)
	if gz.issue != 0 {
		t.Fatal("gzip", gz.issue)
	}
	if b.arenaUsed == 0 || b.arenaUsed >= len(b.arena) {
		t.Fatal("unexpected arena use", b.arenaUsed)
	}
	for _, raw := range [][]byte{first, dec, text.data, gz.data} {
		if cap(raw) > b.arenaUsed {
			t.Fatal("decoder left a writable tail")
		}
	}
	full := b.decodeSpace(len(b.arena) - b.arenaUsed)
	fill := func(dst []byte) {
		for i := range dst {
			dst[i] = 0x55
		}
	}
	fill(full[:cap(full)])
	large := b.decodeSpace(8192)
	fill(large[:cap(large)])
	if header != "application/vnd.example+json" || key != `"$key":` || string(first) != "one" || string(dec) != "A世" || string(text.data) != "two" || string(gz.data) != "three" {
		t.Fatal("decoded values alias each other")
	}
	// A full arena must force growth on append, even for a tiny chunk.
	extra := b.decodeSpace(3)
	if cap(extra) != 3 || cap(first) > len("one\r\n0\r\n\r\n") {
		t.Fatal("unexpected scratch capacity")
	}
	fill(append(first[:cap(first)], 0))
	if key != `"$key":` || string(dec) != "A世" {
		t.Fatal("append corrupted adjacent field")
	}
	b.init()
	if b.arenaUsed != 0 {
		t.Fatal("batch not reset")
	}
}

func compressedFixture(t testing.TB, input []byte, wrapped bool) []byte {
	t.Helper()
	var out bytes.Buffer
	var w io.WriteCloser
	if wrapped {
		w = zlib.NewWriter(&out)
	} else {
		var err error
		w, err = flate.NewWriter(&out, flate.DefaultCompression)
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.Write(input); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// Keep the fresh-reader behavior as an independent reference for reusing
// both inflater types after a truncated prefix or a failed header.
func decodeFreshDeflate(raw []byte, limit int) httpDecoded {
	src := bytes.NewReader(raw)
	var reader io.ReadCloser
	if len(raw) >= 2 && raw[0]&15 == 8 && ((int(raw[0])<<8)|int(raw[1]))%31 == 0 {
		reader, _ = zlib.NewReader(src)
	}
	if reader == nil {
		src.Reset(raw)
		reader = flate.NewReader(src)
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, int64(limit)+1))
	if len(data) > limit {
		return httpDecoded{data[:limit], HTTPBodyDecodeLimit}
	}
	if err != nil || src.Len() != 0 {
		return httpDecoded{data, HTTPContentCoding}
	}
	return httpDecoded{data: data}
}

func FuzzHTTPDeflateReuse(f *testing.F) {
	good := compressedFixture(f, []byte("second stream"), true)
	raw := compressedFixture(f, bytes.Repeat([]byte("abc"), 2048), false)
	for _, v := range [][]byte{nil, good, raw, good[:len(good)-1], append(bytes.Clone(good), 0), {0x78, 0x9c}, {0x78, 0x20, 0, 0, 0, 0}} {
		f.Add(v, uint16(13))
	}
	f.Fuzz(func(t *testing.T, data []byte, n uint16) {
		if len(data) > 1<<15 {
			return
		}
		b := &httpParamBatch{regions: &httpRegionBudget{screen: true}}
		b.init()
		want := decodeFreshDeflate(data, int(n))
		got := b.readHTTPDeflate(data, int(n))
		a := b.readHTTPDeflate(raw, 5)
		z := b.readHTTPDeflate(good, 13)
		if a.issue != HTTPBodyDecodeLimit || string(a.data) != "abcab" || z.issue != 0 || string(z.data) != "second stream" {
			t.Fatal("state leak after reset")
		}
		if got.issue != want.issue || !bytes.Equal(got.data, want.data) {
			t.Fatalf("decoded %d bytes, issue %d, expected %d bytes and %d", len(got.data), got.issue, len(want.data), want.issue)
		}
	})
}

func TestHTTPRegionSpillReuse(t *testing.T) {
	b := &httpParamBatch{regions: &httpRegionBudget{}}
	b.init()
	first := b.allocScratch(4096)
	second := b.decodeSpace(4096)
	second = second[:cap(second)]
	first[0], second[0] = 'A', 'B'
	third := b.allocScratch(4096)
	third[0] = 'C'
	if cap(first) != 4096 || len(second) != 4096 || first[0] != 'A' || second[0] != 'B' || cap(b.spill) > maxHTTPSpill {
		t.Fatal("overlapping or unbounded spill")
	}
	if allocs := testing.AllocsPerRun(100, func() {
		b.init()
		_ = b.allocScratch(4096)
		_ = b.decodeSpace(4096)
	}); allocs != 0 {
		t.Fatalf("warmed batch allocated %v times", allocs)
	}
	b.init()
	_ = b.decodeSpace(maxHTTPSpill + 1)
	if len(b.spill) != 0 || cap(b.spill) > maxHTTPSpill {
		t.Fatal("oversize body retained")
	}
	b.regions = nil
	owned := b.allocScratch(4096)
	owned[0] = 'X'
	b.regions = &httpRegionBudget{}
	b.init()
	b.allocScratch(4096)[0] = 'Y'
	if owned[0] != 'X' {
		t.Fatal("owned value overwritten by next region")
	}
}

func TestBorrowedNameSpillGrowth(t *testing.T) {
	b := &httpParamBatch{regions: &httpRegionBudget{}}
	name := bytes.Repeat([]byte("x"), 90)
	keys := make([]string, 320)
	run := func() {
		b.init()
		for i := range keys {
			name[0], name[1] = byte(i>>8), byte(i)
			if i%2 == 0 {
				keys[i] = copyTestHeader(b, name)
			} else {
				keys[i] = frameTestName(b, string(name))
			}
		}
	}
	run()
	check := func() {
		t.Helper()
		for i, v := range keys {
			if i%2 != 0 {
				if len(v) != len(name)+3 || v[0] != '"' || v[len(v)-2:] != `":` {
					t.Fatal("key framing", i)
				}
				v = v[1 : len(v)-2]
			}
			if len(v) != len(name) || v[0] != byte(i>>8) || v[1] != byte(i) || v[len(v)-1] != 'x' {
				t.Fatal("overlap", i)
			}
		}
	}
	check()
	// Converting caller bytes to strings is outside the batch. Count
	// only the workspace operations with an already framed key.
	key := string(name)
	if a := testing.AllocsPerRun(25, func() {
		b.init()
		for i := range keys {
			if i%2 == 0 {
				keys[i] = copyTestHeader(b, name)
			} else {
				keys[i] = frameTestName(b, key)
			}
		}
	}); a != 0 || cap(b.spill) > maxHTTPSpill {
		t.Fatalf("warmed allocations %g capacity %d", a, cap(b.spill))
	}
	b.regions = nil
	owned := copyTestHeader(b, name)
	name[1]++
	b.regions = &httpRegionBudget{}
	run()
	check()
	if owned != key {
		t.Fatal("mutated owned header")
	}
}
