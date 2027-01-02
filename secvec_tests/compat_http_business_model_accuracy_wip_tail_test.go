//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"crypto/sha256"
	"github.com/yaklang/secvec"
	"testing"
)

// Repair the checksum after mutations to exercise the format checks.
func FuzzBusinessModel(f *testing.F) {
	o := businessExample(f, businessRequest(`{"metric":"load","value":7}`))
	m, err := secvec.FitHTTPBusiness([]secvec.HTTPBusinessExample{
		{Label: "load", Group: "a", Observation: o},
		{Label: "load", Group: "b", Observation: o},
		{Label: "load", Group: "c", Observation: o},
	}, secvec.HTTPBusinessOptions{})
	if err != nil {
		f.Fatal(err)
	}
	for _, old := range []bool{false, true} {
		seed := *m

		bound, err := seed.BindVocabulary(nil)
		if err != nil {
			f.Fatal(err)
		}
		for _, model := range []*secvec.HTTPBusinessModel{&seed, bound} {
			data, err := model.MarshalBinary()
			if err != nil {
				f.Fatal(err)
			}
			// The v3/v4 and v5/v6 records share their encoding. Produce
			// both historical seeds without mutating private model state.
			if old {
				if data[4] != 5 && data[4] != 6 {
					f.Fatal("unexpected model version")
				}
				data[4] -= 2
				sum := sha256.Sum256(data[:len(data)-sha256.Size])
				copy(data[len(data)-sha256.Size:], sum[:])
				previous, err := secvec.ParseHTTPBusinessModel(data)
				if err != nil {
					f.Fatal(err)
				}
				again, err := previous.MarshalBinary()
				if err != nil || !bytes.Equal(again, data) {
					f.Fatal("legacy seed changed", err)
				}
			}
			f.Add(data[:len(data)-sha256.Size])
		}
	}
	f.Fuzz(func(t *testing.T, content []byte) {
		if len(content) > 64<<10 {
			return
		}
		hash := sha256.Sum256(content)
		data := append(bytes.Clone(content), hash[:]...)
		parsed, err := secvec.ParseHTTPBusinessModel(data)
		if err != nil {
			return
		}
		again, err := parsed.MarshalBinary()
		if err != nil || !bytes.Equal(again, data) {
			t.Fatal("accepted a noncanonical model", err)
		}
	})
}
