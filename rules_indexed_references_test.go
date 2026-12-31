package secvec

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

const (
	entryOne = `{"@type":"GalleryEntry","position":1,"url":"https://media.example.test/set/sky"}`
	entryTwo = `{"@type":"GalleryEntry","position":2,"name":"Clear Blue","item":"https://media.example.test/set/dawn"}`
	entryEnd = `{"@type":"GalleryEntry","position":3,"name":"Morning"}`
	refList  = "[" + entryOne + "," + entryTwo + "," + entryEnd + "]"
)

func TestIndexedReferenceScope(t *testing.T) {
	for _, portable := range []bool{false, true} {
		withPositions := argumentContractIndex(t, portable, true)
		withoutPositions := argumentContractIndex(t, portable, false)
		check := func(text string, want bool) {
			t.Helper()
			b := []byte(text)
			got := withPositions(t, b)
			off := withoutPositions(t, b)
			if got.object != off.object || got.list != off.list || got.ordinal != off.ordinal {
				t.Fatalf("position subscription changed lexical actions: %+v / %+v", got, off)
			}
			if want {
				// The fixtures are canonical JSON. Count their explicit keys
				// independently of both the grammar and the chain collector.
				const key = "\"@type\""
				n := strings.Count(text, key)
				p := got.positions
				if got.object != (n == 1) || got.list != (n > 1) || int(got.ordinal) != n || p.Incomplete ||
					int(p.Count) != n || int(p.Disjoint) != n || int(p.FirstFrom) != strings.Index(text, key) ||
					int(p.LastFrom) != strings.LastIndex(text, key) || int(p.FirstTo-p.FirstFrom) != len(key) || int(p.LastTo-p.LastFrom) != len(key) {
					t.Errorf("width %d, wanted %d complete members; facts %+v", len(b), n, got)
				}
			}
			if got.explained != want {
				t.Errorf("portable %t len %d, %q: got %t, want %t", portable, len(text), text[:min(105, len(text))], got.explained, want)
			}
			if off.explained {
				t.Fatalf("missing positions for len %d", len(text))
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

func FuzzIndexedReference(f *testing.F) {
	for _, s := range []string{entryOne, entryTwo, entryEnd, refList, "[" + entryOne + "," + entryEnd + "]", "{", entryTwo + "..."} {
		f.Add(s)
	}
	indexed := argumentContractIndex(f, false, true)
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
		facts := indexed(t, b)
		if !facts.explained {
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
		if err != nil || !slices.Equal(reencoded, b) || int(facts.ordinal) != len(rows) || int(facts.positions.Disjoint) != len(rows) || len(rows) == 0 || len(rows) > maxLinkedItems || isList != (len(rows) > 1) {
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
