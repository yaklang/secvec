//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"encoding/base64"
	"github.com/yaklang/secvec"
	"slices"
	"testing"
)

func TestMultipartFieldBoundaries(t *testing.T) {
	_, cfg, w := screenWorker(t)
	cfg.Selection.MinK = 32
	value := []byte("inline--ExampleX\r\n--ExampleX-more\r\n--examplex\r\nstill here")
	a := formPart("title", "", value)
	b := formPart("ref", "", []byte("a.oastify.com"))
	r := screenBody(t, cfg, w, formHeader, formBody(a, b), 0)
	if !r.Alert || r.Evidence.Kind != secvec.HTTPBehaviorCallback || r.Evidence.Location != secvec.LocBody || r.Evidence.Index != 1 ||
		r.Regions.Stats.InputFields != 2 || r.Regions.Stats.PayloadBytes != len(value)+len("a.oastify.com") {
		t.Fatal("embedded or folded delimiter", r.Evidence, r.Regions.Stats)
	}
	r = screenBody(t, cfg, w, "Content-Type: multipart/form-data; q=\";boundary=ignore\"; boundary=\"ExampleX\"\r\n", formBody(a, b), 0)
	if !r.Alert || r.Evidence.Kind != secvec.HTTPBehaviorCallback {
		t.Fatal("quoted parameters")
	}
	for _, body := range [][]byte{a, append([]byte("extra"), formBody(a, b)...), formBody(formPart("id", "; name=\"other\"", []byte("text")))} {
		screenBody(t, cfg, w, formHeader, body, secvec.HTTPMultipartFraming)
	}
	r = screenBody(t, cfg, w, formHeader, append([]byte("prefix"), formBody(b, a)...), secvec.HTTPMultipartFraming)
	if !r.Alert || r.Evidence.Kind != secvec.HTTPBehaviorCallback || r.Evidence.Index != 0 {
		t.Fatal("lost first part")
	}
	for _, ct := range []string{"multipart/form-data; boundary=examplex", "multipart/form-data", "multipart/form-data; boundary=ExampleX; boundary=ExampleX"} {
		r = screenBody(t, cfg, w, "Content-Type: "+ct+"\r\n", formBody(a, b), secvec.HTTPMultipartFraming)
		if !r.Alert || r.Evidence.Kind != secvec.HTTPBehaviorCallback {
			t.Fatal("incomplete body lost evidence", ct)
		}
	}
	r = screenBody(t, cfg, w, formHeader, formBody(formPart("file", "; filename=\"a;name=blue.txt\"; filename*=UTF-8''ref.oastify.com", []byte("ordinary"))), 0)
	var names []string
	for _, f := range r.Regions.Fields {
		names = append(names, f.Name)
	}
	slices.Sort(names)
	if !r.Alert || r.Evidence.Kind != secvec.HTTPBehaviorCallback || !slices.Equal(names, []string{"file", "file@filename", "file@filename*"}) {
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
		if !r.Alert || r.Evidence.Kind != secvec.HTTPBehaviorCallback || r.Regions.Stats.PayloadBytes != len(input) {
			t.Fatal("decoded scalar", r.Evidence, r.Regions.Stats)
		}
	}
	raw16 := formBody(formPart("field", "\r\nContent-Type: text/plain; charset=UTF-16LE", encodeUTF16LEHelper(string(input))))
	cfg.MaxDecodeBytes = 64
	r := screenBody(t, cfg, w, formHeader, raw16, 0)
	if !r.Alert || r.Evidence.Kind != secvec.HTTPBehaviorCallback {
		t.Fatal("part-specific encoding", r.Signals, r.Evidence)
	}
	cfg.MaxDecodeBytes = len(input)
	screenBody(t, cfg, w, formHeader, body("base64", "?bad"), secvec.HTTPMultipartFraming)
	screenBody(t, cfg, w, formHeader, body("base64", "YQ==QQ=="), secvec.HTTPMultipartFraming)
	screenBody(t, cfg, w, formHeader, body("base64", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("z"), 14))), secvec.HTTPBodyDecodeLimit)
	screenBody(t, cfg, w, formHeader, body("unknown", "ok"), secvec.HTTPMultipartFraming)
}

func TestMediaBudgetAndIsolation(t *testing.T) {
	_, cfg, w := screenWorker(t)
	clean := mediaFixture(t, "Hello")
	active := mediaFixture(t, "<script>demo</script>")
	for _, ct := range []string{"image/png", "application/octet-stream"} {
		r := screenBody(t, cfg, w, "Content-Type: "+ct+"\r\n", active, 0)
		if !r.Alert || r.Signals&secvec.HTTPActiveUpload == 0 || r.Regions.Stats.MediaBytes != len(active) || r.Regions.Stats.PayloadBytes != 0 {
			t.Fatal("standalone media", r.Signals, r.Regions.Stats)
		}
	}
	r := screenBody(t, cfg, w, formHeader, formBody(imagePart(active)), 0)
	if !r.Alert || r.Signals&secvec.HTTPActiveUpload == 0 || r.Regions.Stats.MediaBytes != len(active) || r.Regions.Stats.MediaParts != 1 {
		t.Fatal("unseen media interior", r.Signals, r.Regions.Stats)
	}
	r = screenBody(t, cfg, w, formHeader, formBody(imagePart(clean)), 0)
	if r.Alert || r.Review || r.Regions.Stats.MediaBytes != len(clean) || r.Regions.Stats.MediaParts != 1 {
		t.Fatal("ordinary media or reuse", r.Signals, r.Regions.Stats)
	}
	cfg.MaxDecodeBytes = 2*len(clean) + 128
	r = screenBody(t, cfg, w, formHeader, formBody(imagePart(mediaFixture(t, "<script>")), imagePart(mediaFixture(t, "</script>"))), 0)
	if r.Alert || !r.Review || r.Signals&secvec.HTTPUploadMarkup == 0 {
		t.Fatal("script combined across parts", r.Signals)
	}
	cfg.MaxDecodeBytes = len(clean)
	r = screenBody(t, cfg, w, formHeader, formBody(imagePart(clean), imagePart(active), formPart("ref", "", []byte("a.oastify.com"))), secvec.HTTPMediaLimit)
	if r.Regions.Stats.MediaParts != 2 || r.Regions.Stats.MediaBytes != len(clean) || r.Signals&secvec.HTTPActiveUpload != 0 || r.Evidence.Kind != secvec.HTTPBehaviorCallback {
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

func TestMultipartOversizeKeepsSibling(t *testing.T) {
	_, cfg, w := screenWorker(t)
	cfg.Limits.MaxBytes = 128
	cfg.Selection.MinK = 16
	body := formBody(formPart("big", "", bytes.Repeat([]byte("x"), 160)), formPart("next", "", []byte("a.oastify.com")))
	r := screenBody(t, cfg, w, formHeader, body, secvec.HTTPPayloadLimit)
	if !r.Alert || r.Evidence.Kind != secvec.HTTPBehaviorCallback || r.Evidence.Index != 1 ||
		r.Regions.Stats.PayloadBytes > cfg.Limits.MaxBytes || r.Regions.Stats.InputFields != 2 {
		t.Fatal("sibling quota", r.Evidence, r.Regions.Stats)
	}
	for _, f := range r.Regions.Fields {
		if (f.Vector[secvec.DimHTTPParamComplete] != 0) != (f.Index == 1) {
			t.Fatal("incorrect truncation", f.Index)
		}
	}
}
