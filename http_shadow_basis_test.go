//go:build minirehs_regions

package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestHTTPShadowEnvelope(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	opts := HTTPShadowOptions{Input: HTTPInputComplete}
	for _, v := range []string{"HTTP/9.9", "HTTP/", "HTTP/2.0", " HTTP/1.1", "HTTP/1.1\r"} {
		req := []byte(strings.Replace(shadowExample, "HTTP/1.1", v, 1))
		r, s, err := d.ShadowInto(req, cfg, nil, w, opts)
		if err != nil || !r.Alert || s.Action != HTTPReview || s.Reasons&HTTPUnsupportedRequestLine == 0 || s.Status&HTTPStatusProtocolError == 0 || s.ValueTested {
			t.Fatalf("%q: %+v, %v", v, s, err)
		}
	}
	for _, wire := range []bool{true, false} {
		w.SetFramingOptions(HTTPFramingOptions{WireMessage: wire})
		for _, line := range []string{"GET\t / HTTP/1.1", "GET  / HTTP/1.1", "GET / HTTP/1.1", "OPTIONS * HTTP/1.0", strings.Repeat("x", 33) + " / HTTP/1.1"} {
			for _, end := range []string{"\r\n", "\n"} {
				_, s, err := d.ShadowInto([]byte(line+end+end), cfg, nil, w, opts)
				good := (line == "GET / HTTP/1.1" || line == "OPTIONS * HTTP/1.0") && (end == "\r\n" || !wire)
				if err != nil || (s.Reasons&HTTPUnsupportedRequestLine == 0) != good {
					t.Fatalf("%q wire=%v: %+v %v", line+end, wire, s, err)
				}
			}
		}
	}
	for _, ww := range []*HTTPRegionWorkspace{w, nil} {
		bad := cfg
		if ww != nil {
			bad.Limits.MaxBytes = -1
		}
		_, s, err := d.ShadowInto([]byte(shadowExample), bad, nil, ww, opts)
		if err == nil || s.Status&HTTPStatusModelError != 0 || s.Status&HTTPStatusConfigurationError == 0 || s.Action != HTTPReview || s.Reasons&HTTPInvalidConfiguration == 0 {
			t.Error(s, err)
		}
	}
	_, s, err := d.ShadowInto([]byte(shadowExample), cfg, nil, w, opts)
	if !s.WouldBlock() || s.Basis != HTTPBasisPipeline || err != nil {
		t.Fatal("stale state", s, err)
	}
}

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

func TestHTTPShadowPrefersBoundTrack(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	// The complete numeric comparison binds on the decoded track only.
	// Splitting it at a JSON boundary must never supply that relation.
	const spaced = "18' AND 51=23-- -"
	for _, tc := range []struct {
		body  string
		want  bool
		track ragel.TrackKind
	}{
		{`{"item":"18'/**/AnD/**/51=23-- -"}`, true, ragel.TrackDecoded},
		{`{"item":"` + spaced + `"}`, true, ragel.TrackRaw},
		{`{"item":"18'/**/AnD/**/","other":"51=23-- -"}`, false, 0},
		{`{"item":"18'/**/AnD/**/51","other":"=23-- -"}`, false, 0},
		{`{"item":"51=23","other":"18"}`, false, 0},
	} {
		raw := bulkRequest("application/json", tc.body)
		r, s, err := d.ShadowInto(raw, cfg, nil, w, HTTPShadowOptions{Input: HTTPInputComplete})
		if err != nil || (s.Basis == HTTPBasisPredicate) != tc.want ||
			tc.want && (!r.Alert || r.Evidence.Kind != HTTPBehaviorSQL || r.Evidence.Track != tc.track) ||
			!tc.want && s.WouldBlock() {
			t.Errorf("want predicate %t on track %d, got evidence %+v basis %d action %v error %v", tc.want, tc.track, r.Evidence, s.Basis, s.Action, err)
		}
	}
}

func argumentBasis(a *argumentState, field *ragel.FieldSyntax, kind HTTPBehavior, loc ParamLocation) HTTPBehaviorBasis {
	return argumentSupport(a, field != nil, kind, loc)
}
