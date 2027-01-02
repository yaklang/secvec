//go:build secvec_accuracy_wip

package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

const fileDataHead = "filename=catalog.json\nContent-Type: application/json\n\n"

const fileDataLeaf = fileDataHead + `{"item":"书籍","locale":"zh-CN","picture":"cover_043.jpg"}`

func TestMorphemeTextManifest(t *testing.T) {
	model, err := secvec.DefaultPayloadModel()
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
