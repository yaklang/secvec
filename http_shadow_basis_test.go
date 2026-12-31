//go:build minirehs_regions

package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

func TestHTTPShadowScalarCall(t *testing.T) {
	scan := argumentContractPlan(t, ragel.SyntaxSQL, ragel.FieldIdentity, nil)
	bind := func(data []byte) *ragel.OperandSummary { return scan(data, len(data)) }
	// Synthetic intervals. No dictionary match is needed for this test.
	for _, tc := range []struct {
		prefix, join, suffix string
		want                 bool
	}{
		{"7", " and ", "(12)", true}, {"'", " OR ", "(0)", true}, {"", "' and ", "(2)", true},
		{"91", " OR ", "(12345678901234567890)", true},
		{"long", " and ", "(2)", false}, {"4", " or other ", "(1)", false}, {"", "select ", "(2)", false},
		{"'", "select ", "(2)", false}, {"123456789012345678901", " and ", "(3)", false},
		{"4", " or ", "(1", false}, {"4", " or ", "()", false}, {"4", " or ", "(1.1)", false},
		{"4", " or ", "(a)", false}, {"4", " or ", "((2))", false}, {"4", " or ", "(123456789012345678901)", false},
	} {
		data := []byte(tc.prefix + tc.join + "f" + tc.suffix)
		end := len(tc.prefix) + len(tc.join) + 2
		a := HTTPFieldSpan{Start: len(tc.prefix), End: end}
		b := HTTPFieldSpan{Start: end - 2, End: end}
		tr := ragel.TrackTrimStats{FirstByte: data[0], FirstNonWS: 0, LastNonWS: len(data) - 1}
		facts := bind(data)
		if vecplan.ScalarInvocation(facts, tr, a.Start, a.End, b.Start, b.End) != tc.want {
			t.Error("binding", tc)
		}
		if vecplan.ScalarInvocation(bind(data[:end-1]), tr, a.Start, a.End, b.Start, b.End) {
			t.Error("truncated", tc)
		}
		b.End--
		if vecplan.ScalarInvocation(facts, tr, a.Start, a.End, b.Start, b.End) {
			t.Error("unrelated endpoint", tc)
		}
		b.End++
		tr.TrimNewlines = 1
		if vecplan.ScalarInvocation(facts, tr, a.Start, a.End, b.Start, b.End) {
			t.Error("newline", tc)
		}
	}
}

func TestHTTPShadowReducerOwnership(t *testing.T) {
	role := argumentContractSymbols(t)

	s := []ragel.Role{role("bool"), role("number"), '=', role("number")}
	gaps := []int{1}
	field := &ragel.FieldSyntax{Changes: 1}
	if argumentBasis(vecplan.RoleRelations(s, gaps), field, false, HTTPBehaviorSQL, LocQuery) != HTTPBasisArgument ||
		argumentBasis(vecplan.RoleRelations(s, gaps), field, false, HTTPBehaviorSQL, LocCookie) != HTTPBasisUnknown ||
		argumentBasis(vecplan.RoleRelations(nil, nil), nil, false, HTTPBehaviorSQL, LocQuery) != HTTPBasisUnknown ||
		argumentBasis(vecplan.RoleRelations(s, gaps), nil, false, HTTPBehaviorCallback, LocQuery) != HTTPBasisUnknown {
		t.Fatal("accepted the wrong reducer")
	}
	for _, r := range []ragel.Role{role("select"), role("filter"), role("as"), role("backup"), role("list")} {
		a := []ragel.Role{r, role("number")}
		if argumentBasis(vecplan.RoleRelations(a, gaps), nil, false, HTTPBehaviorSQL, LocQuery) != HTTPBasisUnknown {
			t.Error("standalone statement", r)
		}
	}
	a := []ragel.Role{role("interpreter"), '-', role("name")}
	if argumentBasis(vecplan.RoleRelations(a, gaps), nil, true, HTTPBehaviorCommand, LocQuery) != HTTPBasisUnknown {
		t.Fatal("unrelated read target")
	}
	a = []ragel.Role{'|', role("name")}
	if argumentBasis(vecplan.RoleRelations(a, gaps), nil, true, HTTPBehaviorCommand, LocQuery) != HTTPBasisArgument {
		t.Fatal("linked read target")
	}
}
