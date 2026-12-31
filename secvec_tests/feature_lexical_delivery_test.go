package secvec_tests

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"testing"
)

// Acquisition of independently supplied (vector, spelling) pairs may
// execute a column. Built-in score consumers must have no such edge.
func lexicalRead(fn *ast.FuncDecl) string {
	var bad string
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		id, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		switch id.Name {
		case "Collect", "LexicalKeyPlan", "Scan", "Feed", "OrderedKeyReader", "projectLexical", "predictWithPayload", "runSlice", "runSliceFast", "predictPosterior", "predictPayloadInput", "NormBytes", "commitSignal", "RescanViews", "independentKeys", "payloadColumns":
			bad = id.Name
		}
		return bad == ""
	})
	return bad
}
func TestLexicalDelivery(t *testing.T) {
	for file, names := range map[string][]string{
		"model.go":             {"predictAcquired"},
		"chain.go":             {"runAcquired", "runAcquiredFast"},
		"chain_columns.go":     {"evaluateAcquired"},
		"payload_intervals.go": {"ObservePartition", "CommitPartition", "emitSupplement"},
		"payload_decision.go":  {"intervalDecision", "traversalEvidence"},
		"fact_entry.go":        {"CommitField"},
		"nn_fast.go":           {"runCFusedObserved", "predictKeyBatch"},
	} {
		fs := token.NewFileSet()
		tree, err := parser.ParseFile(fs, "../"+file, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range names {
			found := false
			for _, d := range tree.Decls {
				f, ok := d.(*ast.FuncDecl)
				if !ok || f.Name.Name != name {
					continue
				}
				found = true
				if bad := lexicalRead(f); bad != "" {
					t.Errorf("%s:%s repeats lexical acquisition via %s", file, name, bad)
				}
			}
			if !found {
				t.Errorf("missing audited consumer %s in %s", name, file)
			}
		}
	}
	for _, file := range []string{"nn_fast.c", "nn_fast.h"} {
		data, err := os.ReadFile("../" + file)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"sv_lexical_hash", "sv_lexical_collect", "sv_predict_verdict_scratch", "sv_predict_2x_batch"} {
			if bytes.Contains(data, []byte(name)) {
				t.Errorf("%s: retired spelling reader %s", file, name)
			}
		}
	}
	probe, err := parser.ParseFile(token.NewFileSet(), "probe.go", "package p;func score(){if late { k.Collect(input) }}", 0)
	if err != nil || lexicalRead(probe.Decls[0].(*ast.FuncDecl)) != "Collect" {
		t.Fatal("missed synthetic late read")
	}
}
