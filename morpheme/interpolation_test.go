package morpheme

import (
	"net/url"
	"testing"
)

func TestInterpolationGrammar(t *testing.T) {
	w := NewWorkspace()
	for _, x := range []struct {
		input                                   string
		form                                    InterpolationForm
		calls, members, indexes, infix, filters uint8
	}{
		{"{{ book.title }}", DoubleBraceExpression, 0, 1, 0, 0, 0},
		{"{{ index.lookup('blue').page(12) }}", DoubleBraceExpression, 2, 2, 0, 0, 0},
		{"${(3+5)}", SigilBraceExpression, 0, 0, 0, 1, 0},
		{"#{page.sum(2,3)}", SigilBraceExpression, 1, 1, 0, 0, 0},
		{"%{catalog['green']}", SigilBraceExpression, 0, 0, 1, 0, 0},
		{"<%= note['title'] %>", PercentAngleExpression, 0, 0, 1, 0, 0},
		{"<% page.show(2+3); %>", PercentAngleExpression, 1, 1, 0, 1, 0},
		{"<#set theme='tea'?lower>", AssignedAngleExpression, 0, 0, 0, 0, 1},
	} {
		for _, mode := range []InputMode{ModePayload, ModeForm, ModeQuery, ModeJSON} {
			raw := []byte(x.input)
			if mode == ModeForm || mode == ModeQuery {
				raw = []byte(url.QueryEscape(x.input))
			}
			cfg := DefaultConfig()
			cfg.Mode, cfg.DeclaredOnly = mode, mode != ModePayload
			run := func() {
				w.Reset(cfg)
				for i := range raw {
					w.FeedChunk(raw[i : i+1])
				}
				if cfg.DeclaredOnly {
					w.InsertTransportBoundary()
				}
				w.Finish()
				p, ok := w.CompleteInterpolation()
				if !ok || p.RawStart != 0 || int(p.RawEnd) != len(raw) || p.Form != x.form || p.Members != x.members || p.Calls != x.calls || p.Indexes != x.indexes || p.Infix != x.infix || p.Filters != x.filters {
					t.Fatalf("shape %q mode %d form %v ok %v", x.input, mode, p.Form, ok)
				}
			}
			run()
			if n := testing.AllocsPerRun(16, run); n != 0 {
				t.Errorf("allocations %g", n)
			}
		}
	}
}

func TestInterpolationIncomplete(t *testing.T) {
	w := NewWorkspace()
	for _, s := range []string{"{{}}", "{{user.}}", "{{ page name }}", "{{ book(] }}", "{{ val(,) }}", "{{val(x,)}}", "{{page[]}}", "{{page['doc'] }}...", "{{v}}{{w}}", "{{ 4+ }}", "{{a..b}}", "{{book().}}", "{{a .b}}", "{{9()}}", "{{1[0]}}", "{{a.b( }}", "{{f(aa;bb)}}", "{{page(\u200b)}}", "<%!>", "<#set name=>", "before {{title}}", "{{title}", "{{ｔｉｔｌｅ.}}"} {
		w.Scan([]byte(s), DefaultConfig())
		if _, ok := w.CompleteInterpolation(); ok {
			t.Errorf("accepted %q", s)
		}
	}
	w.Reset(DefaultConfig())
	w.FeedChunk([]byte("{{ theme"))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte(".title }}"))
	w.Finish()
	if _, ok := w.CompleteInterpolation(); ok {
		t.Fatal("cross-field expression")
	}
}
