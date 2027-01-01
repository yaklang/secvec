//go:build minirehs_regions

package secvec_tests

import (
	"bytes"

	"encoding/binary"
	"hash/crc32"
	"image"
	"image/png"

	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

const formHeader = "Content-Type: multipart/form-data; BOUNDARY=ExampleX\r\n"

func formPart(field, extra string, value []byte) []byte {
	var b bytes.Buffer
	b.WriteString("--ExampleX\r\nContent-Disposition: form-data; name=\"")
	b.WriteString(field)
	b.WriteString("\"" + extra + "\r\n\r\n")
	b.Write(value)
	b.WriteString("\r\n")
	return b.Bytes()
}

func formBody(parts ...[]byte) []byte {
	return append(bytes.Join(parts, nil), []byte("--ExampleX--\r\n")...)
}

// Produce a complete PNG with an uncompressed text chunk. The marker is
// beyond the legacy head and before the old tail inspection window.
func mediaFixture(t testing.TB, marker string) []byte {
	t.Helper()
	var b bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.NoCompression}
	if err := enc.Encode(&b, image.NewGray(image.Rect(0, 0, 256, 256))); err != nil {
		t.Fatal(err)
	}
	text := []byte("tEXtNote\x00" + strings.Repeat("A", 8192) + marker + strings.Repeat("B", 1024))
	out := append([]byte(nil), b.Bytes()[:33]...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(text)-4))
	out = append(out, text...)
	out = binary.BigEndian.AppendUint32(out, crc32.ChecksumIEEE(text))
	out = append(out, b.Bytes()[33:]...)
	if _, err := png.Decode(bytes.NewReader(out)); err != nil {
		t.Fatal(err)
	}
	return out
}

func imagePart(b []byte) []byte {
	return formPart("avatar", "; filename=\"blue.png\"\r\nContent-Type: image/png", b)
}

func BenchmarkHTTPUpload(b *testing.B) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		b.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		b.Fatal(err)
	}
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	raw := append([]byte("POST /media HTTP/1.1\r\n"+formHeader+"\r\n"), formBody(imagePart(mediaFixture(b, "note")))...)
	r, err := d.DetectInto(raw, cfg, nil, &w)
	if err != nil || r.Alert || r.Review || r.Regions.Stats.MediaBytes == 0 {
		b.Fatal(err, r.Signals, r.Regions.Stats)
	}
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := d.DetectInto(raw, cfg, nil, &w); err != nil {
			b.Fatal(err)
		}
	}
}
