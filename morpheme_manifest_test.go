package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/secvec/morpheme"
)

const fileDataHead = "filename=catalog.json\nContent-Type: application/json\n\n"
const fileDataLeaf = fileDataHead + `{"item":"书籍","locale":"zh-CN","picture":"cover_043.jpg"}`

func TestMorphemeTextManifest(t *testing.T) {
	model, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	const zip = "filename=monthly.zip\nContent-Type: application/zip\n\nPK\x03\x04 "
	const gz = "filename=monthly.tar.gz\r\nContent-Type: application/gzip\r\n\r\n\x1f\u008b\x08 "
	const body = "3 reports: north.csv, south.csv, documents/book.pdf"
	for _, total := range []string{fileDataLeaf, zip + body, gz + "system log data reports/export-2025.log"} {
		got, err := model.DetectPayload([]byte(total))
		if err != nil || got.Alert || got.Review {
			t.Errorf("text-only manifest %+v %v", got, err)
		}
	}
}

func TestMorphemeManifestProofIsClosed(t *testing.T) {
	const zip = "filename=monthly.zip\nContent-Type: application/zip\n\nPK\x03\x04 "
	const body = "3 reports: north.csv, south.csv, documents/book.pdf"
	const ok = zip + body
	w := morpheme.NewWorkspace()
	check := func(s string) bool {
		b := []byte(s)
		w.Scan(b, morpheme.DefaultConfig())
		return passiveManifest(w, b)
	}
	if !check(ok) || !check(fileDataLeaf) {
		t.Fatal("missing passive list")
	}
	for _, bad := range []string{
		fileDataLeaf + "{}", fileDataHead + `{"item":"note.png","item":"note.png"}`,
		fileDataHead + `{"role":"cover.png"}`, fileDataHead + `{"image":"a.php.png"}`,
		fileDataHead + `{"image":"../a.png"}`, fileDataHead + `{"a.png":"title"}`,
		"x" + ok, ok + ok, ok + "\nX-Test: text", ok + "\x00", ok + "\r", ok + ";", ok + "%", ok + " extra.docm",
		zip + "opaque data", zip + "list includes .." + "/x.csv", zip + "list includes /x.csv",
		zip + "list includes a.php.jpg", zip + "list includes x.csv.", zip + "list includes a%2eb.csv",
		zip + "list includes x.csv\u200b", zip + "list includes x.csv\x00more", ok + strings.Repeat(", photo.png", 80),
		strings.Replace(ok, ".zip", ".bin.zip", 1), strings.Replace(ok, "application/zip", "text/plain", 1),
		strings.Replace(ok, "\n\n", "\nX-Test: a\n\n", 1), strings.Replace(ok, "PK", "P", 1),
	} {
		if check(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}
