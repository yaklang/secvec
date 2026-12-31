//go:build minirehs_regions

package secvec

import (
	"encoding/base64"
	"github.com/yaklang/secvec/internal/fieldplan"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// This test-only oracle has direct access to the completed synthetic
// spelling. It does not use the compiled prefix declaration.
func referenceIdentifierWord(view []byte, part ragel.WordSpan) bool {
	run := view[part.Start:part.End]
	word := strings.ToLower(string(run))
	envelope := strings.HasPrefix(word, "eyj") || strings.HasPrefix(word, "ro0a") || strings.HasPrefix(word, "gasv") || strings.HasPrefix(word, "aced") || strings.HasPrefix(word, "ac-ed") || strings.HasPrefix(word, "ac:ed") || strings.HasPrefix(word, "ac ed")
	return part.Hits == 0 && !(len(run) >= 4 && envelope) &&
		!(len(run) >= 8 && run[0] == 'P' && (run[1] == 'D' || run[1] == 'H'))
}

func TestHTTPPreWordIdentifier(t *testing.T) {
	var empty fieldplan.Trigrams
	if identifierField(nil, nil) || !identifierField(fieldplan.WordPlan(&empty), nil) {
		t.Fatal("changed missing-engine or empty-plan behavior")
	}
	words := fieldplan.WordPlan(&empty)
	for i, name := range []string{"Oak", "PHDegree", "phDegree", "PDaily42", "PhotoAlbum", "ac-editor", "Acedemy", "gasView", "eyJournal", "ro0Art"} {
		for n := 1; n <= len(name); n++ {
			b := []byte("May " + name[:n] + " garden")
			part := ragel.WordSpan{Start: 4, End: 4 + n}
			want := referenceIdentifierWord(b, part)
			if identifierField(words, b) != want {
				t.Fatalf("identifier %d at length %d changed", i, n)
			}
		}
	}
}

func TestHTTPPreWordAdmissionViews(t *testing.T) {
	var slot admissionColumn
	defer slot.release()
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
			x := slot.capture(&m, []byte(c.raw), c.encoded, p)
			view := c.raw
			if c.encoded {
				data, _, valid, known := slot.primary.Read(containerPlan)
				if !valid || !known {
					t.Fatal("missing transfer")
				}
				view = string(data)
			}
			if !x.valid || x.wordRejected != c.reject || view != c.view || x.width != len(c.view) || x.mask != ragel.BuildByteSetMask(c.view) {
				t.Fatalf("wrong admission projection in case %d", i)
			}
			if c.encoded && (p == cookieWordsOnly || p == cookieRecordText) {
				v, bound := slot.projectionFor(&m, containerPlan)
				owned, _, ok, known := v.Read(containerPlan)
				if !bound || !ok || !known || !v.CoversLexicon(recordWords, owned) {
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
		var m httpFieldMeta
		if slot.assignList(&m, 1, raw) != c.accept {
			t.Fatalf("changed list decision in case %d", i)
		}
		if c.view != c.raw {
			v, bound := slot.projectionFor(&m, printableColumn)
			view, _, ok, known := v.Read(printableColumn)
			if !bound || !ok || !known || string(view) != c.view || !v.CoversLexicon(recordWords, view) {
				t.Fatalf("lost list view in case %d", i)
			}
		}
	}
}

func TestHTTPPreWordDecodedLabel(t *testing.T) {
	var slot admissionColumn
	defer slot.release()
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
		got := slot.label(&m, raw)
		if !got.header || got.admitted != c.admit {
			t.Fatalf("wrong label role in case %d", i)
		}
	}
}

func TestHTTPPreWordSubscribedAllocations(t *testing.T) {
	var slots [3]admissionColumn
	defer func() {
		for i := range slots {
			slots[i].release()
		}
	}()
	val := []byte("oak%20%50HGarden%20elm")
	list := []byte("PHGarden%7Celm")

	label := []byte(base64.StdEncoding.EncodeToString([]byte("{\"lake\":\"oak PHGarden\"}")))
	var m, n, l httpFieldMeta
	var ok bool
	if a := testing.AllocsPerRun(20, func() {
		m, n, l = httpFieldMeta{}, httpFieldMeta{}, httpFieldMeta{}
		x := slots[0].capture(&m, val, true, cookieWordsOnly)
		accepted := slots[1].assignList(&n, 1, list)
		observed := slots[2].label(&l, label)
		ok = x.valid && x.wordRejected && !accepted && observed.header && !observed.admitted
	}); a != 0 || !ok {
		t.Fatalf("unexpected subscribed result or allocations (%g)", a)
	}
}
