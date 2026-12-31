//go:build minirehs_regions

package secvec

import (
	"bytes"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestProjectionBelongsToSingleHTTPField(t *testing.T) {
	var views fieldProjections
	var fields [2]httpFieldMeta
	for i, s := range []string{"a+b%2Bc", "100%25", "%00", "%E4%B8%AD", "%C0", "a%2", "a%00b", "a%25+%2B", "%E2%80%8B", "case%45%2b", ""} {
		raw := []byte(s)
		views.reset()
		views.meta = &fields[i&1]
		views.origin = ragel.IdentifyField(raw)
		// Produce both physical plus policies once. Each reader applies
		// its own UTF-8 and NUL restrictions to its committed view.
		for lane, p := range []*ragel.PercentPlan{uriProofPlan, formProofPlan} {
			views.used[lane] = max(views.used[lane], len(raw))
			views.lane[lane] = p.ProjectField(views.output[lane][:0], raw, nil)
		}
		for _, form := range []bool{false, true, true, false} {
			lane := 0
			if form {
				lane = 1
			}
			var tmp [128]byte
			for _, text := range []bool{i&1 == 0, i&1 != 0} {
				p := []*ragel.PercentPlan{uriProofPlan, formProofPlan}[lane]
				if text {
					p = []*ragel.PercentPlan{uriTextPlan, formTextPlan}[lane]
				}
				got, m, ok, known := views.lane[lane].Read(p)
				if !known {
					t.Fatalf("field %d has no committed status form=%v text=%v", i, form, text)
				}
				var want []byte
				var expected bool
				if text {
					want, expected = singlePercentDecodeUTF8(raw, form, tmp[:0])
				} else {
					want, expected = singlePercentDecodeKeepNul(raw, form, tmp[:0])
				}
				var mask [4]uint64
				for _, c := range want {
					mask[c>>6] |= 1 << (c & 63)
				}
				if ok != expected || !bytes.Equal(want, got) || m != mask {
					t.Fatalf("input %d form=%t text=%t", i, form, text)
				}
			}
		}
	}
	views.release()
	if views.meta != nil || views.used != [2]int{} {
		t.Fatal("projection survived input release")
	}
	for _, b := range views.output {
		for _, c := range b {
			if c != 0 {
				t.Fatal("decoded byte retained")
			}
		}
	}
}

func TestProjectionSteadyState(t *testing.T) {
	var v fieldProjections
	raw := []byte("Section+3%2E2%3A+example")
	if n := testing.AllocsPerRun(200, func() {
		v.reset()
		v.lane[1] = formProofPlan.ProjectField(v.output[1][:0], raw, nil)
		if _, _, ok, known := v.lane[1].Read(formProofPlan); !ok || !known {
			t.Fatal("missing primary view")
		}
		b, _, ok, known := v.lane[1].Read(formTextPlan)
		if !known {
			t.Fatal("unknown text view")
		}
		if !ok || string(b) != "Section 3.2: example" {
			t.Fatal("invalid shared view")
		}
	}); n != 0 {
		t.Fatalf("allocs = %v", n)
	}
}

func TestProjectionSharesJSONWithoutSharingPolicy(t *testing.T) {
	var views fieldProjections
	var fields [2]httpFieldMeta
	defer views.release()
	for i, tc := range []struct {
		raw, decoded     string
		accepted, benign bool
	}{
		{`a\u002fb`, "a/b", true, true},
		{`a\u0062c`, "abc", true, false},
		{`a\u200bc`, "a\u200bc", true, false},
		{`a\u000ac`, "a\nc", true, false},
		{`a\nc`, "a\nc", true, true},
		{`a\fc`, "a\fc", true, false},
		{`a\uD800c`, "", false, false},
		{`text\`, "", false, false},
		{`te\\xt`, `te\xt`, true, true},
	} {
		raw := []byte(tc.raw)
		views.reset()
		views.meta = &fields[i%2]
		slot := &views
		var dst [64]byte
		for _, strict := range []bool{i%2 == 0, i%2 != 0, i%2 == 0} {
			data, ok := slot.json(raw, dst[:0], strict)
			if want := tc.accepted && (!strict || tc.benign); ok != want || ok && string(data) != tc.decoded || !ok && data != nil {
				t.Fatalf("case %d strict %v: accepted %v data %x", i, strict, ok, data)
			}
		}
		other := bytes.Repeat([]byte("r"), len(raw))
		if b, ok := slot.json(other, dst[:0], true); !ok || !bytes.Equal(b, other) {
			t.Fatal("unexpected projection on same-size subview")
		}
	}
	views.release()
	if views.jsonSource != nil || views.jsonUsed != 0 || views.escaped != [3 * maxProofBytes]byte{} {
		t.Fatal("JSON field retained after request")
	}
}

func TestProjectionJSONSteadyState(t *testing.T) {
	var v fieldProjections
	b := []byte(`plain\u0020text`)
	if n := testing.AllocsPerRun(250, func() {
		v.reset()
		x, ok1 := v.json(b, nil, true)
		y, ok2 := v.json(b, nil, false)
		if !ok1 || !ok2 || string(x) != "plain text" || &x[0] != &y[0] {
			t.Fatal("JSON view not shared")
		}
	}); n != 0 {
		t.Fatalf("allocations = %g", n)
	}
}

func TestPercentLayerConsumptionOrder(t *testing.T) {
	var v fieldProjections
	defer v.release()
	for _, input := range []string{"k=One%2Btwo+Three", "X%00abc%41", "%00%00abc", "%43bad%zz", "%FE", "hello+%20", "Ab%0A%01", "%", "a%00\x00", "x%25y", "a%2E.file"} {
		b := []byte(input)
		var storage [192]byte
		for start := 0; start < 6; start++ {
			v.reset()
			for lane, p := range []*ragel.PercentPlan{containerPlan, formContainerPlan} {
				v.used[lane] = max(v.used[lane], len(b))
				v.lane[lane] = p.ProjectField(v.output[lane][:0], b, nil)
				v.expanded[lane] = make([]byte, len(b))
				v.kept[lane] = v.lane[lane].ExpandNUL(v.expanded[lane])
			}
			for j := 0; j < 7; j++ {
				mode := (start + j) % 6
				lane := mode / 3
				p := []*ragel.PercentPlan{containerPlan, uriTextPlan, uriProofPlan, formContainerPlan, formTextPlan, formProofPlan}[mode]
				got, mask, ok, known := v.lane[lane].Read(p)
				if !known {
					got, mask, ok, known = v.kept[lane].Read(p)
				}
				if !known {
					t.Fatalf("consumer %d order %d input %q not committed", mode, start, b)
				}
				var expected [4]uint64
				want, valid := p.Decode(storage[:0], b, &expected)
				if ok != valid || ok && (!bytes.Equal(got, want) || mask != expected) || !ok && (got != nil || mask != [4]uint64{}) {
					t.Fatalf("consumer %d order %d input %q", mode, start, input)
				}
			}
		}
	}
	v.release()
	for _, buf := range v.expanded {
		for _, c := range buf {
			if c != 0 {
				t.Fatal("expanded view retained")
			}
		}
	}
}

// Plain and percent projections for the same logical field keep different
// delimiter offsets. The role can change on each occurrence of a value.
func TestProjectionAssignmentSpans(t *testing.T) {
	var views fieldProjections
	var fields [2]httpFieldMeta
	for round := 0; round < 2; round++ {
		for _, s := range []string{
			"a=1&b=2", "ab=1&cd=x&ab=3", "k=aa%20bb&v=%3D%26", "k=ab%00cd+ef%2B", "k=%2", "flag%3D3%26page%3D7",
			"name=x%2Cy", "a=x%26y%3Dz", "?k=0&r=1", " x=3&a=0 \t", "a=0&b=2&r=3&", "t=1,a=2", "r=%2520",
		} {
			for i, data := range []string{s, "p=1&q=2"} {
				b := []byte(data)
				views.reset()
				views.meta = &fields[i]
				v := &views
				if v.lists[0].ready || v.lists[1].ready {
					t.Fatal("assignment offsets outlived input")
				}
				rm := computeBytePresenceMask(b)
				if round != 0 {
					v.used[0] = max(v.used[0], len(b))
					v.lane[0] = containerPlan.ProjectField(v.output[0][:0], b, nil)
					if _, _, ok, known := v.lane[0].Read(containerPlan); !known || !ok {
						t.Fatal("missing container before assignments")
					}
				}
				a := v.assignments(false)
				name := []byte("field")
				got := a.hppScalarTokens(nil, b, &rm, unknownScalarFacts)
				if want := hppScalarTokens(nil, b, &rm, unknownScalarFacts); got != want {
					t.Fatalf("masked %q got=%v want=%v", data, got, want)
				}
				if got, want := a.hppNamedScalarProof(name, b), hppNamedScalarProof(name, b); got != want {
					t.Fatalf("named %q got=%v want=%v", data, got, want)
				}
				var storage [128]byte
				if end := bytes.IndexByte(b, '='); end >= 0 && bytes.IndexByte(b[:end], '%') < 0 {
					got := a.formSuffix(b, end+1, storage[:])
					var oracle [128]byte
					want := urlUnquoteLoose(b[end+1:], true, oracle[:0])
					if !bytes.Equal(got, want) {
						t.Fatalf("spelling drift on %q", data)
					}
				}
				derived := []byte("color=blue&t=23&color=red")
				d := v.assignments(true)
				d.hppNamedScalarProof(name, derived)
				if !v.lists[1].ready || v.lists[1].pairs.n != 3 {
					t.Fatal("missing derived structure")
				}
				if data == "a=1&b=2" && (!v.lists[0].ready || v.lists[0].pairs.n != 2) {
					t.Fatal("lost wire offsets")
				}
				if got, want := a.hppNamedScalarProof(name, b), hppNamedScalarProof(name, b); got != want {
					t.Fatalf("after derived track %q", data)
				}
			}
		}
	}
	views.release()
	if views.lists != ([2]assignmentProjection{}) {
		t.Fatal("framing state retained")
	}
}

func TestProjectionPrefixAndWhole(t *testing.T) {
	var v fieldProjections
	for _, body := range [][]byte{bytes.Repeat([]byte("ab+c%21%2B"), 440), bytes.Repeat([]byte("q"), 2048), bytes.Repeat([]byte("%42"), 1500)} {
		raw := append(body, []byte("%3A%5B%00%2")...)
		for _, form := range []bool{true, false} {
			v.reset()
			var want [2048]byte
			var mask [4]uint64
			plan := containerPlan
			if form {
				plan = formContainerPlan
			}
			view := plan.ProjectField(make([]byte, len(raw)), raw, nil)
			spelling, _, ok, known := view.Read(plan)
			if !known || !ok {
				t.Fatal("missing container spelling")
			}
			prefix := spelling[:min(len(want), len(spelling))]
			var f ragel.LiteralView
			peelDictionary.Observe(&f, prefix)
			m := f.Mask
			b, complete := plan.Decode(want[:0], raw, &mask)
			projected := !complete
			if !bytes.Equal(b, prefix) || m != mask {
				t.Fatal("prefix includes data from a later position")
			}
			all, _, ok := v.container(raw, form, make([]byte, len(raw)))
			lo, hi := peelDictionary.Matches(b)
			if !ok || projected != (len(all) > len(prefix)) || projected && f.Bits != [2]uint64{lo, hi} || len(all) < len(prefix) || !bytes.HasPrefix(all, prefix) {
				t.Fatal("whole view lost")
			}
		}
	}
	v.release()
}

func TestProjectionMappedAndOriginalKeys(t *testing.T) {
	for _, s := range []string{"language=en&theme=white", "k=a&k=b", "p=v%3D1&w=bb", "v=1+23&t=green", " +t=1&a=2", "?k=3&w=b"} {
		var next assignmentProjection
		raw := []byte(s)
		input := assignmentInput{structure: &next}
		input.hppNamedScalarProof([]byte("field"), raw)
		if s[0] == ' ' || s[0] == '?' {
			if next.ready {
				t.Fatalf("published offsets from a different span on %q", raw)
			}
			continue
		}
		var want, mapped assignmentRecord
		want.read(raw)
		c := cookieAssignmentPlan.Read(raw)
		var pair ragel.FormPair
		for c.Next(&pair, nil) {
			a := c.Assignment()
			if a.MappedHash == 0 {
				t.Fatalf("unbound mapped key %q", raw)
			}
			mapped.observe(&pair, a, len(raw))
		}
		if mapped != want {
			t.Errorf("key mapping changed original assignment facts on %q", raw)
		}
		if !next.ready || want != next.pairs {
			t.Errorf("mapped labels changed structural facts on %q", raw)
		}
	}
}

func TestJSONBorrowedInput(t *testing.T) {
	var v fieldProjections
	owned := []byte("abc\\t")
	v.bindJSON(owned)
	// A same-length temporary slice may occur while the full view is
	// pending. It must not be retained or fill the owner's projection.
	if n := testing.AllocsPerRun(50, func() {
		local := [5]byte{'x', 'y', 'z', '\\', 'n'}
		var dst [5]byte
		b, ok := v.readJSON(local[:], dst[:0], true)
		if !ok || string(b) != "xyz\n" {
			t.Fatal("temporary view")
		}
	}); n != 0 {
		t.Fatalf("borrowed JSON allocated %.2f times", n)
	}
	if v.jsonSize >= 0 {
		t.Fatal("temporary view committed as owner")
	}
	b, ok := v.readJSON(owned, nil, true)
	if !ok || string(b) != "abc\t" {
		t.Fatal("owner not recovered")
	}
}

func TestProjectionDocumentBounds(t *testing.T) {
	var v fieldProjections
	for _, n := range []int{4095, 4096, len(v.escaped) - 1, len(v.escaped), len(v.escaped) + 1, 16383, 16384, 16385} {
		for _, suffix := range []string{"end", "\\u002f", "\\u0061", "\\uD800", "\\"} {
			v.reset()
			b := append(bytes.Repeat([]byte("q"), n-len(suffix)), suffix...)
			for _, benign := range []bool{false, true, false} {
				got, ok := v.json(b, nil, benign)
				spelling, tags, complete := decodeJSONSpelling(b, nil)
				want, valid := jsonFieldResult(spelling, tags, complete, benign)
				if ok != valid || !bytes.Equal(got, want) {
					t.Fatalf("projection %d / %t: ok=%t len=%d", n, benign, ok, len(got))
				}
			}
			if n > 16384 && v.jsonSource != nil || len(v.extendedJSON) > 16384 {
				t.Fatal("document escaped its cap")
			}
		}
	}
	if !bytes.Contains(v.extendedJSON, []byte("qqq")) {
		t.Fatal("no extended projection")
	}
	v.release()
	if !bytes.Equal(v.extendedJSON, make([]byte, len(v.extendedJSON))) || v.escaped != [3 * maxProofBytes]byte{} || v.jsonSource != nil {
		t.Fatal("retained a released document")
	}
}

func TestJSONRecordProjection(t *testing.T) {
	var v fieldProjections
	var temp [64]byte
	for _, tt := range []struct {
		raw, spelling        string
		strict, benign, line bool
	}{
		{"x\\u0000y", "x%00y", false, false, false},
		{"\\uD83D\\uDE04", "\U0001f604", false, false, false},
		{"\\ud800!", "\xed\xa0\x80!", false, false, false},
		{"x\\u0061", "xa", true, false, false},
		{"x\\u000a", "x\n", true, false, true},
		{"x\\n", "x\n", true, true, true},
		{"x\\\\n", "x\\n", true, true, false},
		{"\\u002e", ".", true, true, false},
		{"\\u00", "", false, false, false},
	} {
		for _, recordFirst := range []bool{false, true} {
			v.reset()
			src := []byte(tt.raw)
			if !recordFirst {
				v.json(src, temp[:0], true)
			}
			v.bindJSON(src)
			rec, tags, ok := v.jsonSpelling(src, temp[:0])
			if (tt.spelling != "") != ok || ok && string(rec) != tt.spelling || (tags&jsonEscapedLF != 0) != tt.line {
				t.Errorf("%q got %x tags %d complete %t", tt.raw, rec, tags, ok)
			}
			for _, strict := range []bool{true, false, true} {
				want := tt.benign
				if strict {
					want = tt.strict
				}
				b, pass := v.json(src, temp[:0], !strict)
				if pass != want || pass && (string(b) != tt.spelling || &b[0] != &rec[0]) || !pass && b != nil {
					t.Fatalf("profile order %t strict %t on %q got %x %t", recordFirst, strict, tt.raw, b, pass)
				}
			}
			if v.jsonSize < 0 || v.jsonSize != len(rec) {
				t.Fatal("missing committed result")
			}
		}
	}
}
