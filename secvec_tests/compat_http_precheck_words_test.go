//go:build minirehs_regions

package secvec_tests

import (
	"encoding/base64"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans/cookie"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

func TestHTTPPreWordDeclarations(t *testing.T) {
	p := fieldplan.HTTPWords()
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
	for i := range alpha {
		for j := range alpha {
			b := []byte{alpha[i], alpha[j]}
			s := p.Reduce.Start(p.Index)
			var f ragel.WordFacts
			if s.Feed(b, true, func(w ragel.WordFacts) bool { f = w; return true }) != 0 ||
				!f.Final || f.Start != 0 || f.End != 2 ||
				(f.Prefix != 0) != isStage0Blocked2CharWord(b[0], b[1]) ||
				(f.Whole != 0) != (len(b) >= 2 && len(b) <= 10 && fieldplan.ActionForms().Classify(b) != 0) ||
				int(f.Exact) != p.Simple.Lookup(b) {
				t.Fatalf("declaration mismatch on pair %d/%d", i, j)
			}
		}
	}
}

// Independent reference for the complete two-character alphabet.
func isStage0Blocked2CharWord(b0, b1 byte) bool {
	switch (uint16(b0|0x20) << 8) | uint16(b1|0x20) {
	case 'i'<<8 | 'd', 'l'<<8 | 's', 's'<<8 | 'h', 'n'<<8 | 'c',
		'c'<<8 | 'p', 'm'<<8 | 'v', 'd'<<8 | 'd', 'r'<<8 | 'm',
		'p'<<8 | 's', 'v'<<8 | 'i', 'l'<<8 | 'n', 'd'<<8 | 'u',
		'd'<<8 | 'f', 'i'<<8 | 'p', 's'<<8 | 's', 'a'<<8 | 'r',
		'n'<<8 | 'm', 'l'<<8 | 'd', 'a'<<8 | 's', 'c'<<8 | 'c',
		'g'<<8 | 'o', 'p'<<8 | 'y', 'r'<<8 | 'b', 'p'<<8 | 'l',
		'j'<<8 | 's', 'o'<<8 | 'r', 'i'<<8 | 'n', 'i'<<8 | 's',
		'o'<<8 | 'n', 'i'<<8 | 'f', 'd'<<8 | 'o', 'w'<<8 | 's',
		's'<<8 | '3', 'g'<<8 | 's', 'd'<<8 | 'b':
		return true
	default:
		return false
	}
}

func TestHTTPPreWordFacts(t *testing.T) {
	// Isolate deferred separators from the engine's independent trigrams.
	tables := fieldplan.CompileHTTPWords(&fieldplan.Trigrams{}, &fieldplan.Trigrams{}, nil, nil)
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
		var facts projector.WordSummary
		facts = committedWords(b, tables)
		it := tables.Index.Words(b)
		for _, ok := it.Next(); ok; _, ok = it.Next() {
		}
		if !facts.Ready || facts.Accepted != tc.ok || facts.LowerTail != tc.tail ||
			facts.Mask != it.Mask || facts.Pairs != it.Pairs || facts.Symbols != it.Count {
			t.Errorf("field %d mismatch (ready %v accepted %v tail %d full %v)", i, facts.Ready, facts.Accepted, facts.LowerTail, facts.Mask == it.Mask)
		}
	}
}

func TestHTTPPreWordTerminalAndDictionary(t *testing.T) {
	var base fieldplan.Trigrams
	// Use one neutral trigram to check case-sensitive dictionary admission
	// and a stop with no field-wide facts committed.
	o, a, k := fieldplan.Alphabet()['o'], fieldplan.Alphabet()['a'], fieldplan.Alphabet()['k']
	base[int(o)*fieldplan.IdentifierStride+int(a)] = 1 << k
	tables := fieldplan.CompileHTTPWords(&base, &fieldplan.Trigrams{}, []string{"Oak"}, nil)
	var facts projector.WordSummary
	facts = committedWords([]byte("Oak"), tables)
	if !facts.Accepted || facts.Mask == [4]uint64{} {
		t.Fatal("lost admitted exact word")
	}
	for i, b := range [][]byte{
		[]byte("oak"), []byte("oak maple"),
		[]byte(base64.RawURLEncoding.EncodeToString([]byte("Breeze from the meadow today"))),
	} {
		facts = committedWords(b, tables)
		if !facts.Ready || facts.Accepted || facts.Mask != [4]uint64{} || facts.Symbols != 0 || facts.Pairs != 0 ||
			i == 0 && facts.LowerTail != 3 || i == 1 && facts.LowerTail != 0 {
			t.Fatalf("terminal word %d leaked field facts or changed EOF", i)
		}
	}
	tables = fieldplan.CompileHTTPWords(&base, &fieldplan.Trigrams{}, nil, nil)
	facts = committedWords([]byte("Oak"), tables)
	if facts.Accepted {
		t.Fatal("missing dictionary admitted a trigram")
	}
	facts = committedWords([]byte("elm"), tables)
	if !facts.Accepted {
		t.Fatal("missing dictionary rejected an unrelated word")
	}
}

// This test-only oracle has direct access to the completed synthetic
// spelling. It does not use the compiled prefix declaration.
func referenceIdentifierWord(view []byte, part ragel.WordSpan) bool {
	run := view[part.Start:part.End]
	return part.Hits == 0 && !referenceSerializationPrefix(run) &&
		!(len(run) >= 8 && run[0] == 'P' && (run[1] == 'D' || run[1] == 'H'))
}

func TestHTTPPreWordAllocations(t *testing.T) {
	index := fieldplan.Identifiers()
	accepted := func(b []byte) bool {
		reader := vecplan.IdentifierReduction().Start(index)
		return reader.Feed(b, true, projector.AcceptIdentifier) == 0
	}
	tables := fieldplan.HTTPWords()
	b := []byte("oak..elm 42 blue")
	var facts, before projector.WordSummary
	before = committedWords(b, tables)
	want := accepted(b)
	var ok bool
	if alloc := testing.AllocsPerRun(20, func() {
		facts = committedWords(b, tables)
		ok = accepted(b)
	}); alloc != 0 || !facts.Ready || facts != before || ok != want {
		t.Fatalf("allocated %g times, ready %v, identifier accepted %v", alloc, facts.Ready, ok)
	}
}

// Tags, trigram hits and offsets alone cannot distinguish these two
// spellings. All three producers must supply the same prefix class.
func TestHTTPPreWordPrefixEvidence(t *testing.T) {
	p := fieldplan.WordPlan(&fieldplan.Trigrams{})
	var f [2]ragel.WordFacts
	for i, b := range [][]byte{[]byte("PHGarden"), []byte("phGarden")} {
		reader := vecplan.IdentifierReduction().Start(p)
		if reader.Feed(b, true, func(x ragel.WordFacts) bool { f[i] = x; return true }) != 0 ||
			referenceIdentifierWord(b, f[i].WordSpan) != projector.AcceptIdentifier(f[i]) {
			t.Fatal("word facts disagreed with the spelling oracle")
		}
		text := vecplan.PlainWords().Start(p)
		list := cookieplan.Parts().Start(p)
		var a, z ragel.WordFacts
		textStop, textStatus := text.FeedWordPrefixes(b, true, vecplan.IdentifierLeads(), func(v ragel.WordFacts) bool {
			a = v
			return true
		})
		listStop, listStatus := list.FeedWordPrefixes(append(b, '|', 'a'), nil, true, vecplan.IdentifierLeads(), func(v ragel.WordFacts) bool {
			if v.Start == 0 {
				z = v
			}
			return true
		})
		if textStop || listStop || textStatus != 0 || listStatus != 0 {
			t.Fatal("invalid test projection")
		}
		first := f[i]
		first.Final = false // the list's first word ends at a separator
		if a != f[i] || z != first {
			t.Fatal("word producers disagreed on identical spelling")
		}
	}
	if f[0].WordSpan != f[1].WordSpan || f[0].Prefix == f[1].Prefix ||
		projector.AcceptIdentifier(f[0]) || !projector.AcceptIdentifier(f[1]) {
		t.Fatal("lost case-sensitive prefix evidence")
	}
}

func committedWords(raw []byte, tables fieldplan.HTTPWordPlan) projector.WordSummary {
	reader := tables.Reduce.Start(tables.Index)
	var dst projector.WordReducer
	status := reader.Feed(raw, true, dst.Observe)
	return dst.Finish(reader.Mask, reader.Count, reader.Pairs, status)
}
