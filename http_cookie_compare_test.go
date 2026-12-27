package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/cookieplan"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// The generated labels determine the expected answer independently.
// Check the compiled reference, the stream and the batch against it.
func TestCookieLinkedBookLabels(t *testing.T) {
	head, err := fieldplan.CompileWireForms(`paper[ \t]`).WithOutputs(cookieplan.LinkedPrefix | 1<<(cookieplan.Launch-cookieplan.Simple))
	if err != nil {
		t.Fatal(err)
	}
	g, err := ragel.CompileCookieNamesWithFragmentPlan(cookieplan.FieldSchema(true), fieldplan.BindingKeys(), ragel.CookieFragmentPlan{
		Forms: head, First: cookieplan.Simple, Prefixes: cookieplan.LinkedPrefix | 1<<(cookieplan.Launch-cookieplan.Simple), ContinueAfter: "p ",
	})
	if err != nil {
		t.Fatal(err)
	}
	spec := cookieplan.LinkedOperands()
	spec.Forms = cookieplan.LinkedForms("album", "note", "~", "owner")
	g, err = g.WithStreamingFragmentComparison(spec)
	if err != nil {
		t.Fatal(err)
	}
	type record struct {
		text  string
		equal bool
	}
	var records []record
	word := &ragel.PhraseWords{Quotes: "'\""}
	binding, err := ragel.CompilePhrase(ragel.PhraseSpec{MaxBytes: 512, Separators: " \t", States: []ragel.PhraseState{
		{Name: "title", Words: word, Reference: ragel.RememberWord, Rules: []ragel.PhraseRule{{Pattern: fieldplan.FilePattern, Next: "author"}}},
		{Name: "author", Words: word, Reference: ragel.RequireSameWord, Rules: []ragel.PhraseRule{{Pattern: fieldplan.FilePattern, Output: 1}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, pad := range []string{"", " ", "\t\t"} {
		for _, a := range []string{"", "'", `"`} {
			for _, b := range []string{"", "'", `"`} {
				for _, name := range []string{"/Blue", "/blue", "/Blu", "/Blue2", "/Blu.e", "/Bl_ue"} {
					left := a + "/Blue" + a
					right := b + name + b
					before := "paper " + pad + "album\tnote " + pad
					after := before + left + pad + "~" + pad + "owner\t"
					text := after + right
					equals := name == "/Blue"
					v := binding.Start()
					v.Feed([]byte(left+" "), false)
					got := v.Feed([]byte(right), true)
					if got.Status != 0 || (got.Output == 1) != equals {
						t.Fatalf("book label %d", len(records))
					}
					records = append(records, record{text, equals})
				}
			}
		}
	}
	var data strings.Builder
	for _, r := range records {
		data.WriteString("; ")
		data.WriteString(r.text)
		data.WriteString(" \t")
	}
	text := data.String()
	raw := []byte(text)
	stream := g.Reader(nil)
	seen := 0
	for j := 0; j < len(raw); j++ {
		one := [1]byte{raw[j]}
		var ev ragel.CookieEvent
		used, ok := stream.Next(one[:], j == len(raw)-1, false, &ev)
		one[0] = 0
		if used != 1 {
			t.Fatal("stream cursor")
		}
		if ok {
			if seen >= len(records) || ev.Has(cookieplan.LinkUnknown) || ev.Has(cookieplan.LinkEqual) != records[seen].equal || ev.Has(cookieplan.LinkDifferent) == records[seen].equal {
				t.Fatalf("stream proof %d", seen)
			}
			seen++
		}
	}
	if seen != len(records) {
		t.Fatal("stream events", seen)
	}
	c := g.Read(raw)
	var e ragel.CookieEvent
	for i, r := range records {
		if !c.Next(&e, nil, false) || e.Has(cookieplan.LinkUnknown) || e.Has(cookieplan.LinkEqual) != r.equal || e.Has(cookieplan.LinkDifferent) == r.equal || e.FragmentSpan != (ragel.CookieSpan{}) || string(raw[e.Start:e.End]) != r.text {
			t.Fatalf("relation %d", i)
		}
	}
	for _, capFields := range []int{0, 5} {
		pb := httpParamBatch{regions: &httpRegionBudget{screen: true, maxFields: capFields}, views: &httpParamViews{}}
		pb.init()
		cur := g.Read(raw)
		count, orphan := consumeCookiePairs(raw, raw, text, &pb, 24, nil, &cur)
		want := len(records)
		if capFields != 0 {
			want = capFields
		}
		if count != len(records) || orphan || len(pb.views.fields) != want || len(pb.slots) != want || pb.stats.OmittedFields != len(records)-want || pb.current.terminalCommand || pb.current.cookieFragment {
			t.Fatal("batch boundaries changed")
		}
		for i, v := range pb.views.fields {
			if !v.cookieFragment || v.terminalCommand != records[i].equal || string(pb.rawSlices[i]) != records[i].text {
				t.Fatalf("operand %d: caller lost evidence", i)
			}
		}
	}
	for i, v := range []string{"paper album note /Blue ~ owner /Blue.", "paper album note /Blue ~ owner '/Blue", "paper album note /Blue ~ owner /Blue x", "paper album note /Blue ~ owner /Blue=x", "paper album note /蓝 ~ owner /蓝", "paper album note /Blue ~ owner /Blue/"} {
		cur := g.Read([]byte("; " + v))
		if !cur.Next(&e, nil, false) || e.Has(cookieplan.LinkEqual) || e.Has(cookieplan.LinkUnknown) || e.Has(cookieplan.LinkDifferent) != (i == 0) {
			t.Fatalf("partial or assigned label %d", i)
		}
	}
}

func TestCookieLinkedEvidenceScope(t *testing.T) {
	for _, p := range []fielddecision.OperandPlan{0, fielddecision.OperandPresent, fielddecision.CheckLaunch, fielddecision.CheckWrapper} {
		for _, a := range []bool{true, false} {
			for _, b := range []bool{true, false} {
				want := p
				if p == fielddecision.CheckLaunch && a != b {
					want = 0
					if a {
						want = fielddecision.OperandPresent
					}
				}
				if got := fielddecision.ResolveCookieEquality(p, false, a, b); got != want {
					t.Fatal("incomplete evidence escaped its role")
				}
				if got := fielddecision.ResolveCookieEquality(p, true, a, b); got != p {
					t.Fatal("unknown comparison changed the pending decision")
				}
			}
		}
	}
	receiver := fieldplan.CompileWireForms(cookieplan.LinkedWords().Receiver)
	words := strings.Split(cookieplan.FragmentPOSIX, "|")
	words = append(words, "pypy", "python", "python3.11.2", "python000.2", "perl5", "perl.", "pypy1234", "python1..2", "python1.2.3.4", "Ruby", "paper")
	for _, w := range words {
		for _, path := range []string{"", "/bin/", "/usr/bin/"} {
			label := path + w
			token := []byte(label)
			role := fieldplan.ProgramClass(token)
			wantHead := role == "transfer"
			expected := false
			switch role {
			case "shell", "python", "perl", "php", "ruby", "node", "lua":
				expected = true
			}
			v := fieldplan.ReceiverEntry().Start()
			proof := v.Feed(token, true)
			if proof.Status != 0 || (proof.Output&fieldplan.PhrasePipeline != 0) != expected {
				t.Fatal("receiver continuation differs from the independent role list")
			}
			if (receiver.Classify(token) != 0) != expected {
				t.Fatal("receiver vocabulary differs from the original word class")
			}
			c := cookieplan.ScreenFields().Read([]byte("; " + label + " notes"))
			var e ragel.CookieEvent
			if !c.Next(&e, nil, false) || e.Has(cookieplan.LinkedHead) != wantHead || e.Has(cookieplan.LinkUnknown) || e.Has(cookieplan.LinkEqual) || e.Has(cookieplan.LinkDifferent) {
				t.Fatal("first word selected an unrelated role")
			}
		}
	}
}
