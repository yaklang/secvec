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
	scan := argumentContractPlan(t, ragel.SyntaxTokens, ragel.FieldIdentity, map[string]string{"paint": "output", "draw": "status"})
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
			decision := ProjectOperandExecution(scan(b, i), HTTPBehaviorCommand)
			kind, complete := decision.Kind, decision.Complete
			got := complete && kind == HTTPBehaviorCommand
			if got != tc.match {
				t.Fatalf("expr=%q cut=%d match=%t", tc.expr, i, got)
			}
		}
	}
}

func TestArgumentLaunchBoundary(t *testing.T) {
	scan := argumentContractPlan(t, ragel.SyntaxTokens, ragel.FieldIdentity, map[string]string{"render": "interpreter", "paint": "status"})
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
			facts := scan(b, i)
			decision := ProjectOperandExecution(facts, HTTPBehaviorCommand)
			launch, complete, v := decision.Launch, decision.Complete, facts.Syntax
			if launch != tc.ok {
				t.Fatalf("input %q at cut %d, tokens %d", tc.input, i, v.Tokens)
			}
			if v.Newlines != 0 && complete {
				t.Error("relaxed unrelated grammar")
			}
		}
	}
}
