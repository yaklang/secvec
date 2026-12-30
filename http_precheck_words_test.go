//go:build minirehs_regions

package secvec

import (
	"encoding/base64"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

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
