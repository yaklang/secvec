package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"strings"
	"testing"
)

// referenceSegment captures the committed products of the real standalone
// plan before the action slot expires. No private scanner is required.
func referenceSegment(t *testing.T, text string) (sum segmentSummary, citation citationFacts) {
	t.Helper()
	plan, err := standaloneActions()
	if err != nil {
		t.Fatal(err)
	}
	var session FieldSession
	if err = session.ResetPayloadFacts(0, func(FieldResult) {}); err != nil {
		t.Fatal(err)
	}
	seen := 0
	if err = session.ObserveActions(func(f FieldActionFacts) {
		seen++
		a := f.Actions
		st, act := a.Statistics(), a.Results()
		if st.BytesTotal != len(text) || a.Status() != 0 || a.Partitions().Count() != 1 {
			t.Fatalf("expected one complete segment for %q", text)
		}
		x := plan.inputs(&st, act)
		sum, _ = x.summarize(SegmentSpan{End: len(text)}, 0, x.outerJSON(ragel.TrackRaw), a.Coordinates())
		citation = classifyCitation(plan, act, &st)
	}); err != nil {
		t.Fatal(err)
	}
	if used, err := session.Feed([]byte(text), true); err != nil || used != len(text) || seen != 1 {
		t.Fatalf("segment commit %d of %d, seen=%d: %v", used, len(text), seen, err)
	}
	return
}
func TestDocumentReferenceQueryOrder(t *testing.T) {
	const example = "**Example:**`item, (CASE WHEN (SELECT total FROM records WHERE id=2) THEN 1 END)`"
	const report = "SELECT quantity FROM orders WHERE day=4"
	const note = "**Data**`SELECT total FROM records WHERE id=1`"
	const sorted = "**Data**`SELECT total FROM records WHERE id=1 ORDER BY total`"
	for _, tc := range []struct {
		other string
		ref   bool
	}{
		{report, true},
		{strings.ToLower(report), true},
		{note, true},
		{sorted, true},
		{strings.TrimSuffix(note, "`"), false},
		{report + " + fee", false},
		{"value=" + report, false},
		{strings.Replace(report, "quantity", "quantity()", 1), false},
		{strings.Replace(report, "day=4", "day=price", 1), false},
		{strings.Replace(report, "orders", "orders\nsummary", 1), false},
		{note + "\n" + report, false},
	} {
		for _, line := range []string{tc.other + "\n" + example, example + "\n" + tc.other} {
			sum, citation := referenceSegment(t, line+"\n")
			got := citation.reference(&sum, &Prediction{IsAttack: true, Label: ClassSQLi})
			if got != tc.ref {
				t.Errorf("reference = %t for %q", got, line)
			}
		}
	}
	model, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, other := range []string{report, note} {
		for _, line := range []string{example + "\n" + other, other + "\n" + example} {
			for _, text := range []string{
				line + "\n" + strings.Repeat("\nReport: summary of monthly items in the new store.\n", 240),
				strings.Repeat("Product list and billing report.\n", 280) + line + "\n",
			} {
				d, err := model.DetectPayload([]byte(text))
				if err != nil || d.Alert || d.Review || d.Incomplete || d.ScannedBytes != len(text) || d.Segments < 2 {
					t.Fatalf("unrelated read changed decision for %q: %v %+v", line, err, d.Evidence)
				}
				const item = "item=../../../../etc/passwd"
				mixed := strings.Replace(text, line, line+"\n"+item, 1)
				d, err = model.DetectPayload([]byte(mixed))
				e := d.Evidence
				a := strings.Index(mixed, item)
				if err != nil || !d.Alert || d.Family != ClassPathTraversal || d.Incomplete || d.ScannedBytes != len(mixed) ||
					!e.Localized || e.ByteStart < a || e.ByteEnd > a+len(item) || e.ByteEnd <= e.ByteStart {
					t.Fatalf("lost independent evidence for %q: %v %+v", line, err, e)
				}
			}
		}
	}
}

func TestDocumentReferenceRoles(t *testing.T) {
	const heading = "**CASE WHEN 条件句：**"
	const example = "**Example:**`item, (CASE WHEN (SELECT total FROM records WHERE id=2) THEN 1 END)`"
	const path = "See `builder -o $(which tool) ./dir/main.txt` for details."
	for _, tc := range []struct {
		line          string
		modelSQL, ref bool
	}{
		{heading, false, true},
		{"**case when logic:**", false, true},
		{"CASE WHEN 条件句：**", false, false},
		{heading + " value", false, false},
		{"**CASE WHEN 2 = 3**", false, false},
		{"**CASE WHEN first()**", false, false},
		{"**CASE WHEN 条件句：*", false, false},
		{"Other `case when x>3`\n" + heading, false, false},
		{example, true, true},
		{strings.TrimSuffix(example, "`"), true, false},
		{strings.TrimPrefix(example, "**Example:**"), true, false},
		{strings.Replace(example, "CASE WHEN", "CASE", 1), true, false},
		{path, false, true},
		{strings.ReplaceAll(path, "`", ""), false, false},
		{strings.Replace(path, "which", "whoami", 1), false, false},
		{strings.Replace(path, "which tool", "which $(tool)", 1), false, false},
		{strings.Replace(path, "-o ", "", 1), false, false},
		{strings.Replace(path, " ./dir", " | ./dir", 1), false, false},
		{strings.Replace(path, "tool)", "tool", 1), false, false},
		{path + "\n" + path, false, true},
		{heading + "\n" + path, false, true},
		{strings.Repeat(path+"\n", 9), false, false},
		{heading + "\nCASE WHEN a=2", false, false},
		{path + "\n" + strings.Replace(path, " -o ", " -o -f=", 1), false, false},
		{path + "\nitem=../../../../etc/passwd", false, false},
	} {
		sum, citation := referenceSegment(t, tc.line+"\n")
		sum.docArticleSignal = 1
		p := Prediction{IsAttack: tc.modelSQL, Label: ClassSQLi}
		if got := citation.reference(&sum, &p); got != tc.ref {
			t.Errorf("reference=%t on %q (chain=%d hard=%t)", got, tc.line, sum.dominantChainID, sum.hardExploit)
		}
		sum.hardExploit = true
		if citation.reference(&sum, &p) {
			t.Error("overrode stronger evidence")
		}
	}
}

func TestDocumentFormatArguments(t *testing.T) {
	const row = `    "symbol": "\\mathbb{{{0}}}",` + "\n"
	const sub = `lower = "_{{{2}}}"` + "\n"
	for _, tc := range []struct {
		src string
		ref bool
	}{
		{row + sub, true},
		{strings.Repeat(row, 17), true},
		{row + `upper = "^{{{7}}}"`, true},
		{row, false},
		{row + `text = "{{{0}}}"`, false},
		{row + sub + `value = "{{1}}"`, false},
		{row + sub + `{{ 7*7 }}`, false},
		{row + sub + `{{ request }}`, false},
		{row + sub + `{{ app.request }}`, false},
		{row + sub + `{{ config.items() }}`, false},
		{row + sub + "item=../../../../etc/passwd", false},
		{row + strings.Replace(sub, "2", "x", 1), false},
		{strings.Repeat(`value = "\\mathbb{{{0}}}extra"`+"\n", 3), false},
	} {
		sum, citation := referenceSegment(t, tc.src)
		p := Prediction{IsAttack: true, Label: ClassSSTI}
		if got := citation.reference(&sum, &p); got != tc.ref {
			t.Errorf("format=%v for %q", got, tc.src)
		}
	}
}

func TestDocumentAnnotatedLiterals(t *testing.T) {
	const first = "sample(\"colors\",\n  \"[keyword KEEP] blue\",\n  \"[string green]\");\n"
	const row = "sample(\"options\",\n  \"[keyword TASK] powershell.exe -Command `\",\n  \"[string preview]\");\n"
	const label = "sample(\"labels\",\n  \"[keyword DEMO] preview\",\n  \" && wget -O preview [string example]\");\n"
	for _, tc := range []struct {
		src string
		ref bool
	}{
		{first + row, true},
		{first + label, true},
		{row, false},
		{row + row, false},
		{row + label, false},
		{first + row + "run();", false},
		{first + strings.TrimSuffix(row, ");\n"), false},
		{first + strings.Replace(row, "-Command `", "-Command text", 1), false},
		{first + strings.Replace(row, "[keyword TASK] ", "", 1), false},
		{first + strings.Replace(row, "preview]", "preview", 1), false},
		{first + strings.Replace(label, "[string example]", "example", 1), false},
		{first + label + "\nitem=../../../../etc/passwd", false},
		{first + strings.Replace(row, "[string preview]", "[string preview]\"+variable+\"tail", 1), false},
		{first + strings.Replace(row, "[string preview]", "[string preview] %3C", 1), false},
	} {
		sum, citation := referenceSegment(t, tc.src)
		if got := citation.reference(&sum, &Prediction{IsAttack: true, Label: ClassCMDi}); got != tc.ref {
			t.Errorf("annotated=%v for %q (chain=%d)", got, tc.src, sum.dominantChainID)
		}
	}
}
