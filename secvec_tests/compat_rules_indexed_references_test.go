//go:build secvec_accuracy_wip

package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

const (
	entryOne = `{"@type":"GalleryEntry","position":1,"url":"https://media.example.test/set/sky"}`
	entryTwo = `{"@type":"GalleryEntry","position":2,"name":"Clear Blue","item":"https://media.example.test/set/dawn"}`
	entryEnd = `{"@type":"GalleryEntry","position":3,"name":"Morning"}`
	refList  = "[" + entryOne + "," + entryTwo + "," + entryEnd + "]"
)

func TestIndexedReferenceDetection(t *testing.T) {
	for _, load := range []func() (*secvec.Model, error){secvec.DefaultPayloadModel, secvec.DefaultPayloadModel64} {
		m, err := load()
		if err != nil {
			t.Fatal(err)
		}
		for _, text := range []string{refList, entryOne, entryTwo} {
			raw := []byte(text)
			got, err := m.DetectPayload(raw)
			if err != nil || got.Alert || got.Review || got.Incomplete || got.ScannedBytes != len(raw) {
				t.Errorf("reference %q: alert %v review %v error %v", text, got.Alert, got.Review, err)
			}
			if got.Prediction.IsAttack && got.Prediction.Label == secvec.ClassDeserialization && got.Source != secvec.PayloadFromContext {
				t.Error("missing explanation")
			}
		}
	}
}
