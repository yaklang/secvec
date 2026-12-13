package secvec

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

const (
	entryOne = `{"@type":"GalleryEntry","position":1,"url":"https://media.example.test/set/sky"}`
	entryTwo = `{"@type":"GalleryEntry","position":2,"name":"Clear Blue","item":"https://media.example.test/set/dawn"}`
	entryEnd = `{"@type":"GalleryEntry","position":3,"name":"Morning"}`
	refList  = "[" + entryOne + "," + entryTwo + "," + entryEnd + "]"
)

func TestIndexedReferenceScope(t *testing.T) {
	e := getRulesEngine()
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		check := func(text string, want bool) {
			t.Helper()
			b := []byte(text)
			opts := summaryStreamOptions(e, len(b))
			opts.CollectChainPositions = true
			if _, err := p.ScanStream(b, 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			if got := indexedReferences(sc, e); got != want {
				t.Fatalf("len %d, %q: got %t, want %t", len(text), text[:min(105, len(text))], got, want)
			}
			opts.CollectChainPositions = false
			if _, err := p.ScanStream(b, 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			if indexedReferences(sc, e) {
				t.Fatal("missing positions")
			}
		}
		check(entryOne, true)
		check(entryTwo, true)
		check(refList, true)
		check("["+entryOne+","+entryTwo+"]", true)
		for _, text := range []string{
			entryEnd, "[" + entryOne + "]", refList + "!", entryOne + entryTwo,
			"[" + entryTwo + "," + entryOne + "]", "[" + entryOne + "," + entryEnd + "]", "[" + entryOne + "," + entryOne + "]",
			strings.Replace(refList, "GalleryEntry", "DifferentRow", 1),
			strings.Replace(entryOne, "GalleryEntry", "pkg.GalleryEntry", 1),
			strings.Replace(entryOne, "GalleryEntry", "[GalleryEntry]", 1),
			strings.Replace(entryOne, "GalleryEntry", "Some"+strings.Repeat("Name", 15), 1),
			strings.Replace(entryOne, `"position":1`, `"position":1,"position":1`, 1),
			strings.Replace(entryOne, `"position":1`, `"position":1,"@type":"NewType"`, 1),
			strings.Replace(entryOne, "media.example.test", "127.0.0.1", 1),
			strings.Replace(entryOne, "media.example.test", "user@media.example.test", 1),
			strings.Replace(entryOne, "/sky", "/sky?x=1", 1),
			strings.Replace(entryOne, "/sky", "/%2f", 1),
			strings.Replace(entryOne, "/sky", "/ro0ab", 1),
			strings.Replace(entryOne, "/sky", "/../sky", 1),
			strings.Replace(entryOne, "/sky", "/sky\x00", 1),
			strings.Replace(entryOne, "/sky", "/sky\n", 1),
			strings.Replace(entryOne, "/sky", "/{{x}}", 1),
		} {
			check(text, false)
		}
		var fields []string
		for n := 1; n <= maxLinkedItems+1; n++ {
			fields = append(fields, strings.Replace(entryOne, ":1,", fmt.Sprintf(":%d,", n), 1))
			if n >= maxLinkedItems {
				check("["+strings.Join(fields, ",")+"]", n == maxLinkedItems)
			}
		}
		check(entryTwo, true)
	}
}

func TestIndexedReferenceDetection(t *testing.T) {
	for _, load := range []func() (*Model, error){DefaultPayloadModel, DefaultPayloadModel64} {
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
			if got.Prediction.IsAttack && got.Prediction.Label == ClassDeserialization && got.Source != PayloadFromContext {
				t.Error("missing explanation")
			}
		}
	}
}

func FuzzIndexedReference(f *testing.F) {
	for _, s := range []string{entryOne, entryTwo, entryEnd, refList, "[" + entryOne + "," + entryEnd + "]", "{", entryTwo + "..."} {
		f.Add(s)
	}
	e := getRulesEngine()
	sc, err := e.prog.NewScratch()
	if err != nil {
		f.Fatal(err)
	}
	defer sc.Close()
	type entry struct {
		Type     string `json:"@type"`
		Position int    `json:"position"`
		Name     string `json:"name,omitempty"`
		URL      string `json:"url,omitempty"`
		Item     string `json:"item,omitempty"`
	}
	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > 8192 {
			return
		}
		b := []byte(text)
		opts := summaryStreamOptions(e, len(b))
		opts.CollectChainPositions = true
		if _, err := e.prog.ScanStream(b, 0, opts, sc); err != nil {
			t.Fatal(err)
		}
		if !indexedReferences(sc, e) {
			return
		}
		var rows []entry
		isList := len(b) > 0 && b[0] == '['
		if !isList {
			b = append(append([]byte{'['}, b...), ']')
		}
		if err := json.Unmarshal(b, &rows); err != nil {
			t.Fatal(err)
		}
		reencoded, err := json.Marshal(rows)
		if err != nil || !slices.Equal(reencoded, b) || len(rows) == 0 || len(rows) > maxLinkedItems || isList != (len(rows) > 1) {
			t.Fatal("incomplete or repeated member")
		}
		for i, m := range rows {
			if len(m.Type) < 4 || len(m.Type) > 48 || m.Type != rows[0].Type || m.Position < 1 || isList && m.Position != i+1 ||
				m.Item == "" && m.URL == "" && (i == 0 || i != len(rows)-1 || m.Name == "") {
				t.Fatalf("broken relation at %d", i)
			}
		}
	})
}
