//go:build minirehs_regions

package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// Substitute rendering verbs so incomplete command blocks can be
// checked independently of the word dictionary.
func TestArgumentOperationBoundary(t *testing.T) {
	s, err := ragel.NewSyntaxState(ragel.SyntaxOptions{Languages: ragel.SyntaxTokens}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.SetTokenReducer(func(reg *ragel.TokenRegisters, t ragel.SyntaxToken) {
		c := argumentClass(t)
		if t.EqualFold("paint") {
			c = argOutput
		}
		if t.EqualFold("draw") {
			c = argStatus
		}
		(*argumentState)(reg).reduce(t, c)
	})
	for _, tc := range []struct {
		expr  string
		match bool
	}{
		{"() { theme; }; paint green", true},
		{"() { theme; } >render { paint red; draw; }", true},
		{"() { theme; } { paint red; }", true},
		{"() { theme; } { paint red;", false},
		{"() { theme; } { paint; }", false},
		{"() { theme; } { paint red; } more", false},
		{"() { theme; } >render", false},
		{"() { theme; } >'draw' { paint red; }", false},
		{"() { paint red; }", false},
		{"() { theme }; draw", false},
		{"() { theme; } draw", false},
		{"() { theme; }; draw.name", false},
		{"() { theme; }; paint 'red", false},
		{"( ) { theme; }; draw", false},
		{"() { theme; }; paint red\n", false},
		{"sh -c 'paint blue'", true},
		{"sh -c 'draw'", true},
		{"sh -d 'draw'", false},
		{"sh - c 'draw'", false},
		{"sh -c 'draw' more", false},
		{"sh -c 'draw\"", false},
		{"sh -c 'story'", false},
		{"`id`", false},
		{"`hostname`", false},
		{"&groups", false},
		{"() { theme; } { paint blue; hostname; }", true},
		{"sh -c 'paint " + strings.Repeat("rose ", 20) + "'", false},
		{"$SHELL -c 'draw'", true},
		{"${SHELL} -c 'draw'", true},
		{"$ {SHELL} -c 'draw'", false},
		{"$COLOR -c 'draw'", false},
	} {
		b := []byte(tc.expr)
		for i := 0; i <= len(b); i++ {
			s.Reset()
			s.Push(b[:i])
			s.Push(b[i:])
			v := s.Finish()
			a := completedArgument(v, s.Reduction())
			got := a != nil && a.behavior(v, ragel.SyntaxTokens) == HTTPBehaviorCommand
			if got != tc.match {
				t.Fatalf("expr=%q cut=%d match=%t", tc.expr, i, got)
			}
		}
	}
}

func TestArgumentLaunchBoundary(t *testing.T) {
	s, err := ragel.NewSyntaxState(ragel.SyntaxOptions{Languages: ragel.SyntaxTokens}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.SetTokenReducer(func(reg *ragel.TokenRegisters, t ragel.SyntaxToken) {
		c := argumentClass(t)
		if t.EqualFold("render") {
			c = argInterpreter
		}
		if t.EqualFold("paint") {
			c = argStatus
		}
		(*argumentState)(reg).reduce(t, c)
	})
	for _, tc := range []struct {
		input string
		ok    bool
	}{
		{"render -c paint", true}, {"time render -c paint\n", true}, {"nice render -c paint\r\n", true},
		{"env\trender -c paint", true}, {"exec render -c paint", true}, {"setsid render -c paint", true},
		{"please render -c paint", false}, {"time render -c paint here", false}, {"time render -c paint\npaint", false},
		{"paint", false}, {"render -c", false}, {"render -c drawings", false}, {"render -C paint", false},
		{"render - c paint", false}, {"render-c paint", false}, {"render -cpaint", false},
		{"\nrender -c paint", false}, {"render -c paint\n\n", false}, {"render -c paint\r", false},
		{"render -c 'paint'", false}, {"render -c paint\x00", false}, {"render\n-c paint", false},
	} {
		b := []byte(tc.input)
		for i := 0; i <= len(b); i++ {
			s.Reset()
			s.Push(b[:i])
			s.Push(b[i:])
			v := s.Finish()
			a := (*argumentState)(s.Reduction())
			if a.launch() != tc.ok {
				t.Fatalf("input %q at cut %d, tokens %d", tc.input, i, v.Tokens)
			}
			if v.Newlines != 0 && completedArgument(v, s.Reduction()) != nil {
				t.Error("relaxed unrelated grammar")
			}
		}
	}
}
