//go:build minirehs_regions

package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// Role substitutions are declarations for harmless fixture vocabulary.
// The producer, including the selected decoder, must run before delivery.
// The fixture never classifies a token or assembles an operand.
func argumentContractPlan(t testing.TB, language ragel.SyntaxLanguage, encoding ragel.FieldEncoding, aliases map[string]string) func([]byte, int) *ragel.OperandSummary {
	t.Helper()
	plan, err := vecplan.ArgumentOperands(ragel.SyntaxOptions{Languages: language, Field: encoding}, aliases)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := plan.NewReader()
	if err != nil {
		t.Fatal(err)
	}
	return func(data []byte, cut int) *ragel.OperandSummary {
		t.Helper()
		reader.Reset()
		reader.Push(data[:cut])
		reader.Push(data[cut:])
		facts := reader.Finish()
		return &facts
	}
}

func argumentContractSymbols(t testing.TB) func(string) ragel.Role {
	t.Helper()
	return func(name string) ragel.Role {
		t.Helper()
		id, ok := vecplan.LookupOperandRole(name)
		if !ok || id < 256 {
			t.Fatalf("missing argument role %q", name)
		}
		return id
	}
}

func TestArgumentContractRoleDeclarations(t *testing.T) {
	opts := ragel.SyntaxOptions{Languages: ragel.SyntaxSQL}
	for _, tc := range []struct{ word, role, problem string }{
		{"entry", "undefined", "vecplan: unknown argument role"},
		{"SeLeCt", "number", "vecplan: competing argument roles"},
	} {
		p, err := vecplan.ArgumentOperands(opts, map[string]string{tc.word: tc.role})
		if p != nil || err == nil || err.Error() != tc.problem {
			t.Errorf("alias %q: plan=%v error=%v", tc.word, p != nil, err)
		}
	}
	read := argumentContractPlan(t, ragel.SyntaxSQL, opts.Field, map[string]string{"SeLeCt": "select", "entry": "select"})
	facts := read([]byte("EnTrY"), 2)
	id, ok := vecplan.LookupOperandRole("select")
	if !ok || !facts.Complete() || facts.Count != 1 || facts.Tokens[0].Role != id || facts.Tokens[0].RawStart != 0 || facts.Tokens[0].RawEnd != 5 {
		t.Fatal("an equivalent alias did not yield the declared role and span")
	}
}
