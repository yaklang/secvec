//go:build minirehs_regions

package secvec

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"net/url"
	"slices"
	"testing"
)

func TestBusinessContentCarriers(t *testing.T) {
	// Two kinds of content on the same message API. No application or
	// endpoint information is available to the classifier.
	var examples []HTTPBusinessExample
	for i, group := range []string{"a", "b", "c"} {
		for _, row := range []struct{ name, value string }{
			{"notice", []string{"Hello world", "See you tomorrow", "Daily report"}[i]},
			{"article", []string{"<b>New</b>", "<em>Latest</em>", "<p>Notes</p>"}[i]},
		} {
			o := businessExample(t, businessRequest(`{"role":"editor","content":"`+row.value+`"}`))
			examples = append(examples, HTTPBusinessExample{row.name, group, o})
		}
	}
	model, err := FitHTTPBusinessContent(examples, HTTPBusinessOptions{})
	if err != nil || model.CenterCount() != 2 {
		t.Fatalf("centers: %v %v", model.CenterCount(), err)
	}
	check := func(m *HTTPBusinessModel) {
		t.Helper()
		for _, row := range []struct {
			label string
			raw   []byte
		}{
			{"notice", businessQuery("message=Boa%20tarde&speaker=author")},
			{"notice", businessForm("speaker=editor&message=" + url.QueryEscape("周五 例会"))},
			{"article", businessQuery("message=" + url.QueryEscape("<article>Notice</article>") + "&speaker=author")},
			{"article", businessRequest(`{"speaker":"user","message":"<p>News</p>"}`)},
			{"", businessRequest(`{"speaker":"user","message":24}`)},
			{"", businessRequest(`[{"role":"author"},{"content":"News feed"}]`)},
			{"", businessRequest(`{"role":"Monday morning","content":"reader"}`)},
			{"", businessRequest(`{"role":"<b>New</b>","content":"reader"}`)},
			{"", businessRequest(`{"role":"reader","content":"https://example.test/item"}`)},
		} {
			o := businessExample(t, row.raw)
			before := o
			r := m.Classify(&o)
			if r.Label != row.label || (r.Status == HTTPBusinessMatched) != (row.label != "") || o != before {
				t.Errorf("want %q, got %+v for %q", row.label, r, row.raw)
			}
			if row.label != "" && r.Support != 3 {
				t.Errorf("support: %+v", r)
			}
		}
	}
	check(model)
	o := examples[0].Observation
	if n := testing.AllocsPerRun(100, func() { model.Classify(&o) }); n != 0 {
		t.Fatalf("content classification allocated %.1f", n)
	}
	var nilModel *HTTPBusinessModel
	if x := nilModel.Classify(&o); x.Status != HTTPBusinessUnknown {
		t.Errorf("nil model: %+v", x)
	}
	first, err := model.MarshalBinary()
	if err != nil || !bytes.HasPrefix(first, []byte(contentMagic)) {
		t.Fatal("content header", err)
	}
	slices.Reverse(examples)
	twice, err := FitHTTPBusinessContent(append(examples, examples...), HTTPBusinessOptions{})
	if err != nil {
		t.Fatal(err)
	}
	more, err := twice.MarshalBinary()
	if err != nil || !bytes.Equal(more, first) {
		t.Fatal("duplicate examples changed content centers", err)
	}
	for _, bind := range []bool{false, true} {
		pred, magic := model, contentMagic
		if bind {
			pred, err = model.BindVocabulary(nil)
			if err != nil {
				t.Fatal(err)
			}
			magic = boundContentMagic
		}
		b, err := pred.MarshalBinary()
		if err != nil || !bytes.HasPrefix(b, []byte(magic)) || bytes.Contains(b, []byte("Daily report")) {
			t.Fatal("content export", err)
		}
		parsed, err := ParseHTTPBusinessModel(b)
		if err != nil {
			t.Fatal(err)
		}
		check(parsed)
		again, err := parsed.MarshalBinary()
		if err != nil || !bytes.Equal(again, b) {
			t.Fatal("changed format", err)
		}
		if bind {
			bad := o
			bad.vocabulary[0] ^= 1
			if parsed.Classify(&bad).Status != HTTPBusinessVocabularyMismatch {
				t.Fatal("vocabulary changed")
			}
		}
	}
	// Recompute the checksum after inserting a binding for an absent role.
	bad := bytes.Clone(first)
	pos := businessHeader + 1 + int(bad[businessHeader]) + 8 + 2*len(businessValues{})
	binary.LittleEndian.PutUint16(bad[pos:], 1)
	seal := func(b []byte) []byte {
		body := b[:len(b)-sha256.Size]
		sum := sha256.Sum256(body)
		return append(body, sum[:]...)
	}
	for _, p := range [][]byte{seal(bad), seal(bytes.Clone(first[:len(first)-1])), first[:businessHeader]} {
		if _, err := ParseHTTPBusinessModel(p); err == nil {
			t.Error("accepted invalid content model")
		}
	}
}

func TestBusinessContentSupport(t *testing.T) {
	// Repeating a rare pattern inside one group is still one vote.
	f := func(s string) HTTPBusinessObservation { return businessExample(t, businessRequest(s)) }
	normal := f(`{"metric":"visits","value":"open today"}`)
	swapped := f(`{"metric":"open today","value":"visits"}`)
	if normal.partners == swapped.partners || normal.ordered == swapped.ordered {
		t.Fatal("lost role binding")
	}
	var examples []HTTPBusinessExample
	for _, g := range []string{"one", "two", "three", "four"} {
		examples = append(examples, HTTPBusinessExample{"status", g, normal})
	}
	for i := 0; i < 12; i++ {
		examples = append(examples, HTTPBusinessExample{"status", "one", swapped})
	}
	m, err := FitHTTPBusinessContent(examples, HTTPBusinessOptions{MaxCenters: 1, MinSimilarity: .5})
	if err != nil {
		t.Fatal(err)
	}
	if x := m.Classify(&swapped); x.Status != HTTPBusinessAmbiguous || x.Mismatch != HTTPBusinessMetric || x.Label != "" || x.Support != 4 {
		t.Errorf("unsupported pair %+v", x)
	}
	if x := m.Classify(&normal); x.Label != "status" || x.Support != 4 {
		t.Errorf("valid pair %+v", x)
	}
	// Scope boundaries must prevent all cross-products, even when a
	// single request contributes several legitimate role pairs.
	both := f(`[{"metric":"visits","value":"open today"},{"value":"visits","metric":"open today"}]`)
	for i, got := range both.ordered {
		if want := normal.ordered[i] | swapped.ordered[i]; got != want {
			t.Errorf("pair %d got %x want %x", i, got, want)
		}
	}
	mixed := f(`{"metric":"visits","series":"open today","reading":"visits","value":"open today"}`)
	if !mixed.mixedPair || m.Classify(&mixed).Status != HTTPBusinessAmbiguous {
		t.Error("learned cross-product in ambiguous object")
	}
	if _, err := FitHTTPBusinessContent([]HTTPBusinessExample{{"ambiguous", "a", mixed}}, HTTPBusinessOptions{}); err == nil {
		t.Error("fit ambiguous object")
	}
	if _, err := FitHTTPBusiness([]HTTPBusinessExample{{"ambiguous", "a", mixed}}, HTTPBusinessOptions{}); err != nil {
		t.Error("changed ordinary fit", err)
	}
}

func TestBusinessContentDialog(t *testing.T) {
	f := func(messages string) HTTPBusinessObservation {
		return businessExample(t, businessRequest(`{"messages":[`+messages+`]}`))
	}
	const user = `"role":"user"`
	const reply = `"role":"assistant"`
	const question = `"content":"Hello there"`
	const html = `"content":"<p>News</p>"`
	const input = `"content":[{"text":"Hello there","type":"input_text"}]`
	const output = `"content":[{"type":"output_text","text":"<p>News</p>"}]`
	pair := func(a, b string) HTTPBusinessObservation {
		return f(`{` + user + "," + a + `},{` + b + "," + reply + `}`)
	}
	publish, read := pair(question, html), pair(html, question)
	parts := f(`{` + reply + "," + output + `},{` + input + "," + user + `}`)
	var a, b businessVector
	if publish.ordered[speakerPair] == read.ordered[speakerPair] ||
		*publish.projectContent(&a) != *parts.projectContent(&b) ||
		publish.ordered != parts.ordered ||
		parts.Signals()&HTTPBusinessMessage != 0 || publish.Signals()&HTTPBusinessMessage == 0 {
		t.Fatal("invalid ownership or transport signal")
	}
	var examples []HTTPBusinessExample
	for _, group := range []string{"one", "two", "three"} {
		examples = append(examples, HTTPBusinessExample{"publish", group, publish}, HTTPBusinessExample{"read", group, read})
	}
	m, err := FitHTTPBusinessContent(examples, HTTPBusinessOptions{})
	if err != nil {
		t.Fatal(err)
	}
	data, err := m.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	m, err = ParseHTTPBusinessModel(data)
	if err != nil {
		t.Fatal(err)
	}
	if m.Classify(&parts).Label != "publish" || m.Classify(&read).Label != "read" {
		t.Fatal("lost the speaker association after serialization")
	}
	for _, item := range []string{
		user + `,` + output, reply + `,` + input, user + `,"content":[{"type":"text"},{"text":"Hello there"}]`,
		user + `,"content":[{"type":"text","text":7}]`, user + `,"content":[{"type":"text","text":null}]`,
		user + `,"content":[{"type":"text","text":"Hello there","type":null}]`,
		user + `,` + input + `,` + reply, user + `},{` + input,
	} {
		o := f(`{` + item + `}`)
		if o.typedParts || o.ordered[speakerPair] != 0 || m.Classify(&o).Label != "" {
			t.Errorf("borrowed a speaker for %s", item)
		}
	}
	// A valid part must never hide a stray key in another message.
	withStray := f(`{` + user + "," + input + `},{` + user + `}`)
	if !withStray.typedParts || withStray.unpaired != 1<<6 {
		t.Fatal("scope of unpaired role")
	}
}

func TestBusinessContentRequiresSpeakerSupport(t *testing.T) {
	f := func(body string) HTTPBusinessObservation { return businessExample(t, businessRequest(body)) }
	user := f(`{"messages":[{"role":"user","content":"book club"}]}`)
	neutral := f(`{"role":"writer","content":"reading list"}`)
	detached := f(`{"messages":[{"role":"user","content":"book club"},{"content":"same day"}]}`)
	duplicate := f(`{"messages":[{"role":"user","content":"book club","role":null}]}`)
	for _, allow := range []bool{false, true} {
		var examples []HTTPBusinessExample
		for _, group := range []string{"a", "b", "c"} {
			examples = append(examples, HTTPBusinessExample{"notes", group, user})
			if allow || group == "a" {
				examples = append(examples, HTTPBusinessExample{"notes", group, neutral})
			}
		}
		m, err := FitHTTPBusinessContent(examples, HTTPBusinessOptions{MaxCenters: 1})
		if err != nil {
			t.Fatal(err)
		}
		b, err := m.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		m, err = ParseHTTPBusinessModel(b)
		if err != nil {
			t.Fatal(err)
		}
		if m.Classify(&user).Label != "notes" || (m.Classify(&neutral).Label != "") != allow {
			t.Fatal("speaker support must come from independent groups")
		}
		if x := m.Classify(&detached); x.Mismatch&HTTPBusinessMessage == 0 || x.Label != "" {
			t.Fatalf("borrowed the nearest speaker %+v", x)
		}
		if !allow && m.Classify(&duplicate).Label != "" {
			t.Fatal("lost a required binding")
		}
		// A valid checksum cannot add an unsupported reply to this center.
		pos := businessHeader + 1 + int(b[businessHeader]) + 8 + 2*len(businessValues{}) + 2*speakerPair
		b[pos+1] |= 1 << 2
		body := b[:len(b)-sha256.Size]
		sum := sha256.Sum256(body)
		if _, err = ParseHTTPBusinessModel(append(body, sum[:]...)); err == nil {
			t.Fatal("accepted reply support without a reply coordinate")
		}
	}
}
