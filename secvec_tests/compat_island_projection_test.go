//go:build minirehs_regions

package secvec_tests

import (
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestPredicateReductionAlreadyIncludesDepth(t *testing.T) {
	for id := secvec.LampID(0); id < secvec.NumIslandLamps; id++ {
		m := secvec.LampBit(id)
		if !secvec.PredicateLampsMask.Has(id) {
			continue
		}
		for _, lang := range []bool{false, true} {
			if secvec.LampsToActiveGrammars(m, lang) != secvec.LampsToActiveGrammars(m|secvec.LampBit(secvec.LampBracketOverflow), lang) {
				t.Fatalf("predicate %s needs a separate depth activation", id)
			}
		}
	}
}

type islandProjectionExample struct {
	name, text string
	mode       morpheme.InputMode
	view       morpheme.FieldRequest
}

func syntheticIslandExamples() []islandProjectionExample {
	const row = `{"product":"Green tea","warehouse":"North","quantity":24,"ready":true}`
	records := "[" + strings.Repeat(row+",", 5) + row + "]"
	const note = "Store receipt 21, spring collection, published on 12 May. "
	const east = "目录名称和展示颜色，春季绿茶与糕点。"
	varied := strings.Repeat("catalog.item(productId, quantity, price) = total; ", 8)
	plain := morpheme.FieldRequest{SingleView: true}
	doc := morpheme.FieldRequest{SingleView: true, ActiveGrammars: secvec.LampsToActiveGrammars(secvec.LampBit(secvec.LampJSONMembers), false)}
	form := url.QueryEscape(records)
	return []islandProjectionExample{
		{"Short", "Summer item 123", morpheme.ModeJSON, plain},
		{"Description", strings.Repeat(note, 7), morpheme.ModeJSON, plain},
		{"Names", strings.Repeat("lightBlueNotesOneTwoThreeFourFive00345 ", 10), morpheme.ModeJSON, plain},
		{"Record", records, morpheme.ModeJSON, doc},
		{"Layout", strings.Repeat("size: medium\ncolor: blue\n", 12), morpheme.ModeJSON, morpheme.FieldRequest{Layout: true, SingleView: true}},
		{"Structured", varied, morpheme.ModeJSON, plain},
		{"Encoded", url.QueryEscape(varied), morpheme.ModeForm, morpheme.FieldRequest{}},
		{"Form", form, morpheme.ModeForm, morpheme.FieldRequest{PreForkDerived: true, ActiveGrammars: doc.ActiveGrammars}},
		{"Unicode", strings.Repeat(east, 7), morpheme.ModeJSON, morpheme.FieldRequest{}},
		{"Escaped", strings.Repeat(`The \u0062ook \"notes\" and writing tools. `, 8), morpheme.ModeJSON, morpheme.FieldRequest{}},
		{"Mixed", strings.Repeat("name=Tea&size=Medium&active=true; ", 12), morpheme.ModeQuery, morpheme.FieldRequest{}},
	}
}

func TestIslandASCIIFieldProjection(t *testing.T) {
	lex := secvec.CompileIslandLexicon()
	x, y := morpheme.NewWorkspace(), morpheme.NewWorkspace()
	for _, tc := range syntheticIslandExamples() {
		raw := []byte(tc.text)
		var work ragel.LexemeWork
		field := lex.Identifiers.BeginField(raw, 0, ragel.RunIndex{}, new(ragel.LexemeBuffer), &work)
		mask, ok := field.Activate(lex.Activation, nil, nil)
		if !ok {
			t.Fatalf("%s: missing compiled activation", tc.name)
		}
		got := secvec.LampMask(mask)
		if want := secvec.IgniteL1PureASCIIFast(raw); got != want {
			t.Fatalf("%s L1 changed: %x vs %x", tc.name, got, want)
		}
		view := tc.view
		view.Words = &field
		x.ReduceField(raw, tc.mode, view)
		y.ReduceField(raw, tc.mode, tc.view)
		if x.Status != y.Status || x.Ledger != y.Ledger || x.ProjectVector() != y.ProjectVector() || x.ProjectContentVector() != y.ProjectContentVector() ||
			!slices.Equal(x.PrimaryAtoms(), y.PrimaryAtoms()) || !slices.Equal(x.DerivedAtoms(), y.DerivedAtoms()) ||
			!slices.Equal(x.PrimaryBoundaries(), y.PrimaryBoundaries()) || !slices.Equal(x.DerivedBoundaries(), y.DerivedBoundaries()) {
			t.Fatalf("%s field outputs changed", tc.name)
		}
		if tc.name == "Short" && (work.UsedWords != 2 || work.UsedSpaces != 2 || work.UsedDecimals != 1 || work.UsedBytes != len(raw)) {
			t.Fatalf("partial projection %+v", work)
		}
		t.Logf("%s projection=%+v", tc.name, work)
	}
}
