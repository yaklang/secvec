package secvec

import (
	"net/url"
	"regexp"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

// Shape is a necessary, not sufficient, condition. In particular the
// consumer also owns the check for competing cues and width mismatches.
func contractOperandReader(t testing.TB, portable bool) func(testing.TB, []byte, bool, func(ragel.FlowActions, labelPlacement, []byte)) {
	t.Helper()
	p, ids := declaredPayload()
	if portable {
		p = p.PureGoView()
	}
	sc, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sc.Close() })
	var sub ragel.ColumnSubscription
	return func(t testing.TB, raw []byte, positions bool, inspect func(ragel.FlowActions, labelPlacement, []byte)) {
		t.Helper()
		opt := contractColumnOptions()
		opt.CollectChainPositions = positions
		_, delivery, err := sub.Scan(p, segmentLanguages(), raw, 0, opt, sc)
		if err != nil || delivery.Status() != 0 || delivery.Statistics().BytesTotal != len(raw) {
			t.Fatalf("operand scan positions=%t: %v status=%v", positions, err, delivery.Status())
		}
		st, actions := delivery.Statistics(), delivery.Results()
		tr := ragel.TrackRaw
		spelling := raw
		if st.HasDecoded {
			tr = ragel.TrackDecoded
			spelling = sc.NormBytes() // Independent regexp oracle only.
		}
		facts, known := vecplan.CaptureOperand(actions, tr, ids.ids.cmdShellExec, &st, delivery.Coordinates())
		shape := noPlacement
		if known {
			shape = projector.OperandPosition(facts, false)
		}
		inspect(delivery, shape, spelling)
	}
}

func TestOperandPlacement(t *testing.T) {
	p, err := standaloneActions()
	if err != nil {
		t.Fatal(err)
	}
	for _, portable := range []bool{false, true} {
		read := contractOperandReader(t, portable)
		check := func(input string, want labelPlacement) {
			t.Helper()
			raw := []byte(input)
			read(t, raw, true, func(a ragel.FlowActions, shape labelPlacement, _ []byte) {
				if want != noPlacement && shape != want {
					t.Errorf("input=%q, shape=%v want=%v", input, shape, want)
				}
				gate := p
				if got := gate.operandPlacement(a, len(raw), operandHints); got != want || got != noPlacement && got != shape {
					t.Errorf("input=%q, placement=%v want=%v", input, got, want)
				}
				if gate.operandPlacement(a, len(raw), operandHints|1<<(DimPrimTemplateExpr-24)) != noPlacement {
					t.Fatal("unrelated cue overridden")
				}
				if gate.operandPlacement(a, len(raw[1:]), operandHints) != noPlacement {
					t.Fatal("misaligned input")
				}
			})
			read(t, raw, false, func(a ragel.FlowActions, _ labelPlacement, _ []byte) {
				if p.operandPlacement(a, len(raw), operandHints) != noPlacement {
					t.Fatal("unavailable positions")
				}
			})
		}
		for _, s := range []string{"library|head|sections", "section;tail;collection;reading", "language|less|styling"} {
			check(s, wordList)
			check(url.QueryEscape(s), wordList)
		}
		check(`{"area":"classes;sleep;cycles;night"}`, tagList)
		check("Waterside Travel & More | Weekend", caption)
		check(`{"heading":"Restaurants, Parks, Books & More"}`, caption)
		check(`{"subject":"Tea, Coffee, Cocoa, & More | Local Picks\n"}`, caption)
		check(url.QueryEscape(`{"section":"Painting, Photography, Theater, & More | Arts\n"}`), caption)
		check(url.QueryEscape(`{"detail":"Restaurants, Parks, Books & More"}`), caption)
		for _, bad := range []string{
			"science|head|", "science|head||arts", "science|head|arts||evening", "science|head;letters",
			"science|head|fixture|tail|end", "science|head|fixture%00", "science|head|fixture%20", "science|head|fixture%0A",
			"science%257Chead%257Cart", "science|head%7Cart", "science%7Chead%7Cart%60",
			"metadata|hostname|field", "metadata|whoami|field", "metadata|env|field", "metadata|pwd|field",
			"hostname|head|topic", "topic|tail|uname", "metadata|dig|field", "label|ping|users",
			"label|zsh|field", "title|head|bash", "Weekly Travel & More | Bash",
			"metadata|head -n 2|field", "metadata|head|field;more;other", "metadata|head|path/other",
			"Local History & More | Annual $arg", "Local History & More | Annual | Series", "Local History & More | -v",
			`{"label":"Marine Science & More","x":"{{test}}"}`, `{"area":"classes;sleep;cycles;"}`,
			`{"label":"Marine Science & More","x":"data|tail|path"}`, "weekly report & sleep 3",
			"weekly report & hostname | Revenue", "library|head|report\x00", "many labels & more example",
			`{"title":"Summer Events, & More | Weekly"}`, `{"title":"Art, Drama, & More | Weekly\nnext"}`,
			`{"title":"Art, Drama, & More | Weekly\\n"}`, `{"title":"Art, Drama, & More | Weekly\n" + "extra"}`,
			`{"title":"Art, Drama, & More | Weekly\n","other":"{{test}}"}`,
			"Art, Drama, & More | Weekly\n", "Art, Drama, & More | Weekly\\n",
		} {
			check(bad, noPlacement)
		}
	}
}

func FuzzOperandList(f *testing.F) {
	read := contractOperandReader(f, false)
	p, err := standaloneActions()
	if err != nil {
		f.Fatal(err)
	}
	for _, s := range []string{"shelf|head|section", "nav|head|eight|pages", "garden;tail;guide", "aside|head|", "", "left|tail|right;", "hi;head;hi", "none;tail;topic;more;subjects"} {
		f.Add(s)
	}
	re := regexp.MustCompile(`^(?:[A-Za-z]{3,}\|){2,3}[A-Za-z]{3,}$|^(?:[A-Za-z]{3,};){2,3}[A-Za-z]{3,}$`)
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 256 {
			return
		}
		b := []byte(s)
		read(t, b, true, func(a ragel.FlowActions, shape labelPlacement, spelling []byte) {
			got := p.operandPlacement(a, len(b), operandHints)
			if got != wordList {
				return
			}
			if shape != wordList {
				t.Fatal("missing word list neighborhood")
			}
			b = spelling
			if !re.Match(b) {
				t.Errorf("invalid list %q", b)
			}
		})
	})
}
