//go:build minirehs_regions

package secvec

import (
	"encoding/base64"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestHTTPPreWordFacts(t *testing.T) {
	// Isolate deferred separators from the engine's independent trigrams.
	tables := &httpFastScalarTables{preWords: compileHTTPPreWords(nil)}
	tables.words = compileHTTPWords(tables)
	for i, tc := range []struct {
		text string
		ok   bool
		tail int
	}{
		{"", true, 0}, {"oak", true, 3}, {"Oak", true, 0}, {"oak.", true, 0},
		{"oak..elm", true, 3}, {"42.days", true, 4}, {"02.days", false, 4},
		{"02 days", true, 4}, {"100.fir", false, 3}, {"1000.fir", true, 3},
		{"in", true, 2}, {"in the meadow", false, 6}, {"oaks and maple", true, 5},
	} {
		b := []byte(tc.text)
		var facts httpWordFacts
		facts.projectHTTPWords(b, tables)
		it := tables.words.Words(b)
		for _, ok := it.Next(); ok; _, ok = it.Next() {
		}
		if !facts.ready || facts.ok != tc.ok || facts.lowerTail != tc.tail ||
			facts.mask != it.Mask || facts.pairs != it.Pairs || facts.symbols != it.Count {
			t.Errorf("field %d mismatch (ready %v accepted %v tail %d full %v)", i, facts.ready, facts.ok, facts.lowerTail, facts.mask == it.Mask)
		}
	}
}

func TestHTTPPreWordTerminalAndDictionary(t *testing.T) {
	var tables httpFastScalarTables
	// Use one neutral trigram to check case-sensitive dictionary admission
	// and a stop with no field-wide facts committed.
	o, a, k := identCharIdxLUT['o'], identCharIdxLUT['a'], identCharIdxLUT['k']
	tables.baseReject[int(o)*identStride+int(a)] = 1 << k
	tables.words = compileHTTPWords(&tables)
	tables.cleanWords = compileExactWords([]string{"Oak"})
	tables.preWords = compileHTTPPreWords(tables.cleanWords)
	var facts httpWordFacts
	facts.projectHTTPWords([]byte("Oak"), &tables)
	if !facts.ok || facts.mask == [4]uint64{} {
		t.Fatal("lost admitted exact word")
	}
	for i, b := range [][]byte{
		[]byte("oak"), []byte("oak maple"),
		[]byte(base64.RawURLEncoding.EncodeToString([]byte("Breeze from the meadow today"))),
	} {
		facts.projectHTTPWords(b, &tables)
		if !facts.ready || facts.ok || facts.mask != [4]uint64{} || facts.symbols != 0 || facts.pairs != 0 ||
			i == 0 && facts.lowerTail != 3 || i == 1 && facts.lowerTail != 0 {
			t.Fatalf("terminal word %d leaked field facts or changed EOF", i)
		}
	}
	tables.preWords = compileHTTPPreWords(nil)
	facts.projectHTTPWords([]byte("Oak"), &tables)
	if facts.ok {
		t.Fatal("missing dictionary admitted a trigram")
	}
	facts.projectHTTPWords([]byte("elm"), &tables)
	if !facts.ok {
		t.Fatal("missing dictionary rejected an unrelated word")
	}
}

func TestHTTPPreWordDeclarations(t *testing.T) {
	p := getHTTPFastScalarTables(getRulesEngine())
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
	for i := range alpha {
		for j := range alpha {
			b := []byte{alpha[i], alpha[j]}
			s := p.preWords.Start(p.words)
			var f ragel.WordFacts
			if s.Feed(b, true, func(w ragel.WordFacts) bool { f = w; return true }) != 0 ||
				!f.Final || f.Start != 0 || f.End != 2 ||
				(f.Prefix != 0) != isStage0Blocked2CharWord(b[0], b[1]) ||
				(f.Whole != 0) != isShortCommandActionWord(b) ||
				int(f.Exact) != p.cleanWords.Lookup(b) {
				t.Fatalf("declaration mismatch on pair %d/%d", i, j)
			}
		}
	}
}

func TestHTTPPreWordIdentifier(t *testing.T) {
	var engine payloadRulesEngine
	if allIdentRunsPassEngine3Gram(nil, nil) || !allIdentRunsPassEngine3Gram(nil, &engine) {
		t.Fatal("changed missing-engine or empty-plan behavior")
	}
	engine.identifierWords = compileIdentifierPlan(&engine.identRejectPairs)
	for i, name := range []string{"Oak", "PHDegree", "phDegree", "PDaily42", "PhotoAlbum", "ac-editor", "Acedemy", "gasView", "eyJournal", "ro0Art"} {
		for n := 1; n <= len(name); n++ {
			b := []byte("May " + name[:n] + " garden")
			part := ragel.WordSpan{Start: 4, End: 4 + n}
			run := b[part.Start:part.End]
			want := !hasMagicB64OrSerLead(run) && !(n >= 8 && run[0] == 'P' && (run[1] == 'D' || run[1] == 'H'))
			if cleanIdentifierSpan(b, part) != want || allIdentRunsPassEngine3Gram(b, &engine) != want {
				t.Fatalf("identifier %d at length %d changed", i, n)
			}
		}
	}
}

func TestHTTPPreWordAllocations(t *testing.T) {
	e := getRulesEngine()
	tables := getHTTPFastScalarTables(e)
	b := []byte("oak..elm 42 blue")
	var facts, before httpWordFacts
	before.projectHTTPWords(b, tables)
	want := allIdentRunsPassEngine3Gram(b, e)
	var ok bool
	if alloc := testing.AllocsPerRun(20, func() {
		facts.projectHTTPWords(b, tables)
		ok = allIdentRunsPassEngine3Gram(b, e)
	}); alloc != 0 || !facts.ready || facts != before || ok != want {
		t.Fatalf("allocated %g times, ready %v, identifier accepted %v", alloc, facts.ready, ok)
	}
}

// Tags, trigram hits and offsets alone cannot distinguish these two
// spellings. A text or segment reader must also project the prefix class
// before its legacy span-only adapter can retire.
func TestHTTPPreWordPrefixEvidence(t *testing.T) {
	p := compileIdentifierPlan(&identRejectTable{})
	var f [2]ragel.WordFacts
	for i, b := range [][]byte{[]byte("PHGarden"), []byte("phGarden")} {
		reader := identifierPreWords.Start(p)
		if reader.Feed(b, true, func(x ragel.WordFacts) bool { f[i] = x; return true }) != 0 ||
			cleanIdentifierSpan(b, f[i].WordSpan) != acceptIdentifierWord(f[i]) {
			t.Fatal("prefix adapter disagreed with streamed facts")
		}
	}
	if f[0].WordSpan != f[1].WordSpan || f[0].Prefix == f[1].Prefix ||
		acceptIdentifierWord(f[0]) || !acceptIdentifierWord(f[1]) {
		t.Fatal("lost case-sensitive prefix evidence")
	}
}
