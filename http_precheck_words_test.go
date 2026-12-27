//go:build minirehs_regions

package secvec

import (
	"encoding/base64"
	"github.com/yaklang/secvec/internal/fieldplan"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/cookieplan"
)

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
		var facts httpWordFacts
		facts.projectHTTPWords(b, tables)
		it := tables.Index.Words(b)
		for _, ok := it.Next(); ok; _, ok = it.Next() {
		}
		if !facts.ready || facts.ok != tc.ok || facts.lowerTail != tc.tail ||
			facts.mask != it.Mask || facts.pairs != it.Pairs || facts.symbols != it.Count {
			t.Errorf("field %d mismatch (ready %v accepted %v tail %d full %v)", i, facts.ready, facts.ok, facts.lowerTail, facts.mask == it.Mask)
		}
	}
}

func TestHTTPPreWordTerminalAndDictionary(t *testing.T) {
	var base fieldplan.Trigrams
	// Use one neutral trigram to check case-sensitive dictionary admission
	// and a stop with no field-wide facts committed.
	o, a, k := identCharIdxLUT['o'], identCharIdxLUT['a'], identCharIdxLUT['k']
	base[int(o)*identStride+int(a)] = 1 << k
	tables := fieldplan.CompileHTTPWords(&base, &fieldplan.Trigrams{}, []string{"Oak"}, nil)
	var facts httpWordFacts
	facts.projectHTTPWords([]byte("Oak"), tables)
	if !facts.ok || facts.mask == [4]uint64{} {
		t.Fatal("lost admitted exact word")
	}
	for i, b := range [][]byte{
		[]byte("oak"), []byte("oak maple"),
		[]byte(base64.RawURLEncoding.EncodeToString([]byte("Breeze from the meadow today"))),
	} {
		facts.projectHTTPWords(b, tables)
		if !facts.ready || facts.ok || facts.mask != [4]uint64{} || facts.symbols != 0 || facts.pairs != 0 ||
			i == 0 && facts.lowerTail != 3 || i == 1 && facts.lowerTail != 0 {
			t.Fatalf("terminal word %d leaked field facts or changed EOF", i)
		}
	}
	tables = fieldplan.CompileHTTPWords(&base, &fieldplan.Trigrams{}, nil, nil)
	facts.projectHTTPWords([]byte("Oak"), tables)
	if facts.ok {
		t.Fatal("missing dictionary admitted a trigram")
	}
	facts.projectHTTPWords([]byte("elm"), tables)
	if !facts.ok {
		t.Fatal("missing dictionary rejected an unrelated word")
	}
}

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

// This test-only oracle has direct access to the completed synthetic
// spelling. It does not use the compiled prefix declaration.
func referenceIdentifierWord(view []byte, part ragel.WordSpan) bool {
	run := view[part.Start:part.End]
	return part.Hits == 0 && !hasMagicB64OrSerLead(run) &&
		!(len(run) >= 8 && run[0] == 'P' && (run[1] == 'D' || run[1] == 'H'))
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
			want := referenceIdentifierWord(b, part)
			if allIdentRunsPassEngine3Gram(b, &engine) != want {
				t.Fatalf("identifier %d at length %d changed", i, n)
			}
		}
	}
}

func TestHTTPPreWordAllocations(t *testing.T) {
	e := getRulesEngine()
	tables := fieldplan.HTTPWords()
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
// spellings. All three producers must supply the same prefix class.
func TestHTTPPreWordPrefixEvidence(t *testing.T) {
	p := compileIdentifierPlan(&identRejectTable{})
	var f [2]ragel.WordFacts
	for i, b := range [][]byte{[]byte("PHGarden"), []byte("phGarden")} {
		reader := identifierPreWords.Start(p)
		if reader.Feed(b, true, func(x ragel.WordFacts) bool { f[i] = x; return true }) != 0 ||
			referenceIdentifierWord(b, f[i].WordSpan) != acceptIdentifierWord(f[i]) {
			t.Fatal("word facts disagreed with the spelling oracle")
		}
		text := cookieWordsOnly.Start(p)
		list := cookieplan.Parts().Start(p)
		var a, z ragel.WordFacts
		textStop, textStatus := text.FeedWordPrefixes(b, true, identifierLeadForms, func(v ragel.WordFacts) bool {
			a = v
			return true
		})
		listStop, listStatus := list.FeedWordPrefixes(append(b, '|', 'a'), nil, true, identifierLeadForms, func(v ragel.WordFacts) bool {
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
		acceptIdentifierWord(f[0]) || !acceptIdentifierWord(f[1]) {
		t.Fatal("lost case-sensitive prefix evidence")
	}
}

func TestHTTPPreWordAdmissionViews(t *testing.T) {
	var engine payloadRulesEngine
	engine.identifierWords = compileIdentifierPlan(&engine.identRejectPairs)
	w := &HTTPRegionWorkspace{engine: &engine}
	defer w.Close()

	// The same spelling has a different word boundary on the wire and
	// in the case-preserving projection. Only the chosen view can reject.
	for i, c := range []struct {
		raw, view       string
		encoded, reject bool
	}{
		{"oak %50HGarden elm", "oak %50HGarden elm", false, false},
		{"oak %50HGarden elm", "oak PHGarden elm", true, true},
		{"oak %70HGarden elm", "oak pHGarden elm", true, false},
		{"oak%20PHGard%65n", "oak PHGarden", true, true},
		{"oak%20PHGard%65", "oak PHGarde", true, false},
		{"phGarden", "phGarden", false, false},
		{"PHGarden", "PHGarden", false, true},
	} {
		for _, p := range []*ragel.TextPlan{cookieWordsOnly, cookieRecordText, displayText, tagText} {
			var m httpFieldMeta
			x, ok := w.projectAdmission(&m, 0, []byte(c.raw), c.encoded, p)
			if !ok || x.wordRejected != c.reject || string(x.view) != c.view || x.mask != ragel.BuildByteSetMask(c.view) {
				t.Fatalf("wrong admission projection in case %d", i)
			}
			if c.encoded && (p == cookieWordsOnly || p == cookieRecordText) {
				v := &w.fieldViews(&m).lane[0]
				if !v.CoversLexicon(recordWords, x.view) {
					t.Fatal("word rejection truncated the independent lexical layer")
				}
			}
		}
	}

	for i, c := range []struct {
		raw, view string
		accept    bool
	}{
		{"oak|PHGarden", "oak|PHGarden", false},
		{"oak|phGarden", "oak|phGarden", true},
		{"PHGarden%7Celm", "PHGarden|elm", false},
		{"phGarden%7Celm", "phGarden|elm", true},
		{"oak%2fPHGarden|elm", "oak/PHGarden|elm", false},
		{"oak%2fphGarden|elm", "oak/phGarden|elm", true},
	} {
		raw := []byte(c.raw)
		mask := ragel.BuildByteSetMask(c.raw)
		var m httpFieldMeta
		if w.cookieListField(&m, 1, raw, &mask) != c.accept {
			t.Fatalf("changed list decision in case %d", i)
		}
		if c.view != c.raw {
			v := &w.fieldViews(&m).lane[0]
			view, _, ok, known := v.Read(printableCookiePlan)
			if !ok || !known || string(view) != c.view || !v.CoversLexicon(recordWords, view) {
				t.Fatalf("lost list view in case %d", i)
			}
		}
	}
}

func TestHTTPPreWordDecodedLabel(t *testing.T) {
	var engine payloadRulesEngine
	engine.identifierWords = compileIdentifierPlan(&engine.identRejectPairs)
	for i, c := range []struct {
		value string
		admit bool
	}{
		{"oak PHGarden", false}, {"oak phGarden", true}, {"oak PHGarde", true},
		// No space means this label does not request the identifier plan.
		{"PHGarden", true},
	} {
		v := []byte("{\"lake\":\"" + c.value + "\"}")
		raw := []byte(base64.StdEncoding.EncodeToString(v))
		var m httpFieldMeta
		got := m.labelRoles(raw, &engine)
		if got&labelHeader == 0 || (got&labelAdmission != 0) != c.admit {
			t.Fatalf("wrong label role in case %d", i)
		}
	}
}

func TestHTTPPreWordSubscribedAllocations(t *testing.T) {
	var engine payloadRulesEngine
	engine.identifierWords = compileIdentifierPlan(&engine.identRejectPairs)
	w := &HTTPRegionWorkspace{engine: &engine}
	defer w.Close()
	val := []byte("oak%20%50HGarden%20elm")
	list := []byte("PHGarden%7Celm")
	mask := ragel.BuildByteSetMask(string(list))
	label := []byte(base64.StdEncoding.EncodeToString([]byte("{\"lake\":\"oak PHGarden\"}")))
	var m, n, l httpFieldMeta
	var ok bool
	if a := testing.AllocsPerRun(20, func() {
		m, n, l = httpFieldMeta{}, httpFieldMeta{}, httpFieldMeta{}
		x, valid := w.projectAdmission(&m, 0, val, true, cookieWordsOnly)
		ok = valid && x.wordRejected && !w.cookieListField(&n, 1, list, &mask) && l.labelRoles(label, &engine)&labelAdmission == 0
	}); a != 0 || !ok {
		t.Fatalf("unexpected subscribed result or allocations (%g)", a)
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
