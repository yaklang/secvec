//go:build minirehs_regions

package secvec

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/png"
	"slices"
	"strings"
	"testing"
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

func TestMultipartFieldBoundaries(t *testing.T) {
	_, cfg, w := screenWorker(t)
	cfg.Selection.MinK = 32
	value := []byte("inline--ExampleX\r\n--ExampleX-more\r\n--examplex\r\nstill here")
	a := formPart("title", "", value)
	b := formPart("ref", "", []byte("a.oastify.com"))
	r := screenBody(t, cfg, w, formHeader, formBody(a, b), 0)
	if !r.Alert || r.Evidence.Kind != HTTPBehaviorCallback || r.Evidence.Location != LocBody || r.Evidence.Index != 1 ||
		r.Regions.Stats.InputFields != 2 || r.Regions.Stats.PayloadBytes != len(value)+len("a.oastify.com") {
		t.Fatal("embedded or folded delimiter", r.Evidence, r.Regions.Stats)
	}
	r = screenBody(t, cfg, w, "Content-Type: multipart/form-data; q=\";boundary=ignore\"; boundary=\"ExampleX\"\r\n", formBody(a, b), 0)
	if !r.Alert || r.Evidence.Kind != HTTPBehaviorCallback {
		t.Fatal("quoted parameters")
	}
	for _, body := range [][]byte{a, append([]byte("extra"), formBody(a, b)...), formBody(formPart("id", "; name=\"other\"", []byte("text")))} {
		screenBody(t, cfg, w, formHeader, body, HTTPMultipartFraming)
	}
	r = screenBody(t, cfg, w, formHeader, append([]byte("prefix"), formBody(b, a)...), HTTPMultipartFraming)
	if !r.Alert || r.Evidence.Kind != HTTPBehaviorCallback || r.Evidence.Index != 0 {
		t.Fatal("lost first part")
	}
	for _, ct := range []string{"multipart/form-data; boundary=examplex", "multipart/form-data", "multipart/form-data; boundary=ExampleX; boundary=ExampleX"} {
		r = screenBody(t, cfg, w, "Content-Type: "+ct+"\r\n", formBody(a, b), HTTPMultipartFraming)
		if !r.Alert || r.Evidence.Kind != HTTPBehaviorCallback {
			t.Fatal("incomplete body lost evidence", ct)
		}
	}
	r = screenBody(t, cfg, w, formHeader, formBody(formPart("file", "; filename=\"a;name=blue.txt\"; filename*=UTF-8''ref.oastify.com", []byte("ordinary"))), 0)
	var names []string
	for _, f := range r.Regions.Fields {
		names = append(names, f.Name)
	}
	slices.Sort(names)
	if !r.Alert || r.Evidence.Kind != HTTPBehaviorCallback || !slices.Equal(names, []string{"file", "file@filename", "file@filename*"}) {
		t.Fatal("filename evidence", names, r.Evidence)
	}
}

func TestMultipartTransferLimits(t *testing.T) {
	_, cfg, w := screenWorker(t)
	input := []byte("a.oastify.com")
	cfg.MaxDecodeBytes = len(input)
	enc := base64.StdEncoding.EncodeToString(input)
	body := func(name, value string) []byte {
		return formBody(formPart("value", "\r\nContent-Transfer-Encoding: "+name, []byte(value)))
	}
	for _, raw := range [][]byte{body("base64", enc[:4]+" \t\r\n"+enc[4:]), body("quoted-printable", "a=2eoastify.com")} {
		r := screenBody(t, cfg, w, formHeader, raw, 0)
		if !r.Alert || r.Evidence.Kind != HTTPBehaviorCallback || r.Regions.Stats.PayloadBytes != len(input) {
			t.Fatal("decoded scalar", r.Evidence, r.Regions.Stats)
		}
	}
	raw16 := formBody(formPart("field", "\r\nContent-Type: text/plain; charset=UTF-16LE", encodeUTF16LEHelper(string(input))))
	cfg.MaxDecodeBytes = 64
	r := screenBody(t, cfg, w, formHeader, raw16, 0)
	if !r.Alert || r.Evidence.Kind != HTTPBehaviorCallback {
		t.Fatal("part-specific encoding", r.Signals, r.Evidence)
	}
	cfg.MaxDecodeBytes = len(input)
	screenBody(t, cfg, w, formHeader, body("base64", "?bad"), HTTPMultipartFraming)
	screenBody(t, cfg, w, formHeader, body("base64", "YQ==QQ=="), HTTPMultipartFraming)
	screenBody(t, cfg, w, formHeader, body("base64", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("z"), 14))), HTTPBodyDecodeLimit)
	screenBody(t, cfg, w, formHeader, body("unknown", "ok"), HTTPMultipartFraming)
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

func TestMediaBudgetAndIsolation(t *testing.T) {
	_, cfg, w := screenWorker(t)
	clean := mediaFixture(t, "Hello")
	active := mediaFixture(t, "<script>demo</script>")
	for _, ct := range []string{"image/png", "application/octet-stream"} {
		r := screenBody(t, cfg, w, "Content-Type: "+ct+"\r\n", active, 0)
		if !r.Alert || r.Signals&HTTPActiveUpload == 0 || r.Regions.Stats.MediaBytes != len(active) || r.Regions.Stats.PayloadBytes != 0 {
			t.Fatal("standalone media", r.Signals, r.Regions.Stats)
		}
	}
	r := screenBody(t, cfg, w, formHeader, formBody(imagePart(active)), 0)
	if !r.Alert || r.Signals&HTTPActiveUpload == 0 || r.Regions.Stats.MediaBytes != len(active) || r.Regions.Stats.MediaParts != 1 {
		t.Fatal("unseen media interior", r.Signals, r.Regions.Stats)
	}
	r = screenBody(t, cfg, w, formHeader, formBody(imagePart(clean)), 0)
	if r.Alert || r.Review || r.Regions.Stats.MediaBytes != len(clean) || r.Regions.Stats.MediaParts != 1 {
		t.Fatal("ordinary media or reuse", r.Signals, r.Regions.Stats)
	}
	cfg.MaxDecodeBytes = 2*len(clean) + 128
	r = screenBody(t, cfg, w, formHeader, formBody(imagePart(mediaFixture(t, "<script>")), imagePart(mediaFixture(t, "</script>"))), 0)
	if r.Alert || !r.Review || r.Signals&HTTPUploadMarkup == 0 {
		t.Fatal("script combined across parts", r.Signals)
	}
	cfg.MaxDecodeBytes = len(clean)
	r = screenBody(t, cfg, w, formHeader, formBody(imagePart(clean), imagePart(active), formPart("ref", "", []byte("a.oastify.com"))), HTTPMediaLimit)
	if r.Regions.Stats.MediaParts != 2 || r.Regions.Stats.MediaBytes != len(clean) || r.Signals&HTTPActiveUpload != 0 || r.Evidence.Kind != HTTPBehaviorCallback {
		t.Fatal("media budget affected sibling", r.Signals, r.Regions.Stats, r.Evidence)
	}
	cfg.MaxDecodeBytes = len(active)
	for _, untrusted := range [][]byte{[]byte("a.oastify.com"), clean[:32], active[:len(active)-1]} {
		r = screenBody(t, cfg, w, formHeader, formBody(imagePart(untrusted)), 0)
		if r.Regions.Stats.MediaBytes != 0 || r.Regions.Stats.PayloadBytes < len(untrusted) {
			t.Fatal("unrecognized envelope skipped")
		}
	}
}

func BenchmarkHTTPUpload(b *testing.B) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		b.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		b.Fatal(err)
	}
	var w HTTPRegionWorkspace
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

func TestMultipartOversizeKeepsSibling(t *testing.T) {
	_, cfg, w := screenWorker(t)
	cfg.Limits.MaxBytes = 128
	cfg.Selection.MinK = 16
	body := formBody(formPart("big", "", bytes.Repeat([]byte("x"), 160)), formPart("next", "", []byte("a.oastify.com")))
	r := screenBody(t, cfg, w, formHeader, body, HTTPPayloadLimit)
	if !r.Alert || r.Evidence.Kind != HTTPBehaviorCallback || r.Evidence.Index != 1 ||
		r.Regions.Stats.PayloadBytes > cfg.Limits.MaxBytes || r.Regions.Stats.InputFields != 2 {
		t.Fatal("sibling quota", r.Evidence, r.Regions.Stats)
	}
	for _, f := range r.Regions.Fields {
		if (f.Vector[DimHTTPParamComplete] != 0) != (f.Index == 1) {
			t.Fatal("incorrect truncation", f.Index)
		}
	}
}

func FuzzHTTPMIMEFraming(f *testing.F) {
	f.Add([]byte("multipart/form-data; boundary=ExampleX"), formBody(formPart("document", "", bytes.Repeat([]byte("q"), 300))))
	f.Add([]byte("multipart/form-data; boundary=ExampleX"), formBody(formPart("x", "", []byte("a"))))
	f.Add([]byte("multipart/form-data; boundary=\"a;b\""), []byte("--a;b\nContent-Disposition: form-data; name=\"k\"\n\nv\n--a;b--"))
	f.Add([]byte("multipart/form-data"), []byte("--x\r\n"))
	f.Fuzz(func(t *testing.T, ct, body []byte) {
		budget := httpRegionBudget{screen: true, decodeBytes: 128, maxBytes: 150, maxFields: 16}
		pb := httpParamBatch{regions: &budget, views: &httpParamViews{}}
		pb.init()
		if len(body)&1 == 0 {
			budget.bulkLimit = 512
			pb.admitBulkBody(len(body), false)
		}
		defer func() {
			if pb.wire.scratch != nil {
				pb.wire.scratch.Close()
			}
		}()
		var sketch httpTokenSketch
		dissectMultipartBody2x(body, ct, &pb, &sketch, 16)
		if budget.used > budget.maxBytes || budget.maxBytes > 512 || budget.decodeBytes != 128 || len(pb.slots) > budget.maxFields ||
			len(pb.slots) != len(pb.rawSlices) || len(pb.views.fields) != len(pb.slots) ||
			pb.stats.Incomplete != (pb.stats.Issues != 0) || pb.stats.MediaBytes > budget.decodeBytes {
			t.Fatal("multipart accounting", pb.stats)
		}
	})
}
