//go:build minirehs_regions

package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestHTTPShadowScalarCall(t *testing.T) {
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
		a := payloadSpan{from: len(tc.prefix), to: end}
		b := payloadSpan{from: end - 2, to: end}
		tr := ragel.TrackTrimStats{FirstByte: data[0], FirstNonWS: 0, LastNonWS: len(data) - 1}
		if scalarCall(tr, a, b, data) != tc.want {
			t.Error("binding", tc)
		}
		if scalarCall(tr, a, b, data[:end-1]) {
			t.Error("truncated", tc)
		}
		b.to--
		if scalarCall(tr, a, b, data) {
			t.Error("unrelated endpoint", tc)
		}
		b.to++
		tr.TrimNewlines = 1
		if scalarCall(tr, a, b, data) {
			t.Error("newline", tc)
		}
	}
}

func TestHTTPShadowReducerOwnership(t *testing.T) {
	s := sqlRoleSequence([]byte{argBool, argNumber, '=', argNumber}, 1)
	field := &ragel.FieldSyntax{Changes: 1}
	if argumentBasis(&s, field, HTTPBehaviorSQL, LocQuery) != HTTPBasisArgument ||
		argumentBasis(&s, field, HTTPBehaviorSQL, LocCookie) != HTTPBasisUnknown ||
		argumentBasis(nil, nil, HTTPBehaviorSQL, LocQuery) != HTTPBasisUnknown ||
		argumentBasis(&s, nil, HTTPBehaviorCallback, LocQuery) != HTTPBasisUnknown {
		t.Fatal("accepted the wrong reducer")
	}
	for _, role := range []byte{argSelect, argFilter, argAs, argBackup, argList} {
		a := sqlRoleSequence([]byte{role, argNumber}, 1)
		if argumentBasis(&a, nil, HTTPBehaviorSQL, LocQuery) != HTTPBasisUnknown {
			t.Error("standalone statement", role)
		}
	}
	a := sqlRoleSequence([]byte{argInterpreter, '-', argName}, 1)
	a[argFacts] |= argReadTarget
	if argumentBasis(&a, nil, HTTPBehaviorCommand, LocQuery) != HTTPBasisUnknown {
		t.Fatal("unrelated read target")
	}
	a = sqlRoleSequence([]byte{'|', argName}, 1)
	a[argFacts] |= argReadTarget
	if argumentBasis(&a, nil, HTTPBehaviorCommand, LocQuery) != HTTPBasisArgument {
		t.Fatal("linked read target")
	}
}

func argumentBasis(a *argumentState, field *ragel.FieldSyntax, kind HTTPBehavior, loc ParamLocation) HTTPBehaviorBasis {
	return argumentSupport(a, field != nil, kind, loc)
}
