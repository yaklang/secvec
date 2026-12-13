package secvec

import (
	"net/url"
	"regexp"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestOperandPlacement(t *testing.T) {
	e := getRulesEngine()
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		check := func(input string, want labelPlacement) {
			t.Helper()
			raw := []byte(input)
			opts := summaryStreamOptions(e, len(raw))
			opts.CollectChainPositions = true
			if _, err := p.ScanStream(raw, 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			got := locateOperand(e, sc, raw, operandHints)
			if got != want {
				t.Errorf("input=%q, placement=%v want=%v", input, got, want)
			}
			if locateOperand(e, sc, raw, operandHints|1<<(DimPrimTemplateExpr-24)) != 0 {
				t.Fatal("unrelated cue overridden")
			}
			if locateOperand(e, sc, raw[1:], operandHints) != 0 {
				t.Fatal("misaligned input")
			}
			opts.CollectChainPositions = false
			if _, err := p.ScanStream(raw, 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			if locateOperand(e, sc, raw, operandHints) != 0 {
				t.Fatal("unavailable positions")
			}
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

func TestOperandDetection(t *testing.T) {
	for _, load := range []func() (*Model, error){DefaultPayloadModel, DefaultPayloadModel64} {
		m, err := load()
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range []string{"shelf%7Chead%7Csection", "books|cat|stories", "Garden Design & More | Favorites", `{"heading":"Restaurants, Parks, Books & More"}`} {
			b := []byte(raw)
			result, err := m.DetectPayload(b)
			if err != nil || result.Incomplete || result.Alert || result.Review || result.Risk != 0 || result.Family != "" || result.ScannedBytes != len(b) {
				t.Errorf("%q alert=%v review=%v family=%v err=%v", raw, result.Alert, result.Review, result.Family, err)
			}
			if result.Prediction.IsAttack && !result.Prediction.AllowlistVetoed && result.Source != PayloadFromContext {
				t.Errorf("%q missing context attribution", raw)
			}
		}
	}
}

func FuzzOperandList(f *testing.F) {
	e := getRulesEngine()
	sc, err := e.prog.NewScratch()
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { sc.Close() })
	for _, s := range []string{"shelf|head|section", "nav|head|eight|pages", "garden;tail;guide", "aside|head|", "", "left|tail|right;", "hi;head;hi", "none;tail;topic;more;subjects"} {
		f.Add(s)
	}
	re := regexp.MustCompile(`^(?:[A-Za-z]{3,}\|){2,3}[A-Za-z]{3,}$|^(?:[A-Za-z]{3,};){2,3}[A-Za-z]{3,}$`)
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 256 {
			return
		}
		b := []byte(s)
		opts := summaryStreamOptions(e, len(b))
		opts.CollectChainPositions = true
		if _, err := e.prog.ScanStream(b, 0, opts, sc); err != nil {
			t.Fatal(err)
		}
		if locateOperand(e, sc, b, operandHints) != wordList {
			return
		}
		if sc.Stats.HasDecoded {
			b = sc.NormBytes()
		}
		if !re.Match(b) {
			t.Errorf("invalid list %q", b)
		}
	})
}
