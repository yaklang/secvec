package secvec

import (
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestJSONArgumentIndexConsumers(t *testing.T) {
	for _, tc := range []struct {
		raw                        string
		active, complete, ordinary bool
	}{
		{"{\"title\":\"January\",\"items\":[true, false, null]}", false, true, true},
		{"{\"title\":\"January\",\"  user \":\"reader\",\"month\":1}", true, true, true},
		{"{\"title\":\"a\\\"b\",\"user\":\"viewer\"}", true, true, true},
		{"{\"description\":\"blue?\",\"note\":\"a\\\\u0001\"}", true, true, true},
		{"{\"title\":\"\\u674e\",\"next\":\"green\"}", true, true, true},
		{"{\"items\":[\"January\",{\"value\":+4}]}", false, true, false},
		{"{\"items\":[1.00,2e-2,3.0,4e+1]}", false, true, true},
		{"{\"items\":[100,1e-310,2]}", false, true, false},
		{"{\"label\":\"AnYoF\",\"value\":0}", false, true, false},
		{"{\"items\":[2,3},\"user\":\"demo\"}", true, false, false},
		{"{\"user\":\"demo\", \"title\":\"partial", true, false, false},
		{"{\"user\":\"demo\"} {}", true, false, false},
		{"{\"name\":false,\"title\":\"blue\",}", false, false, false},
	} {
		raw := []byte(tc.raw)
		var quote, body quoteIndex
		quote.scan(raw, true, true, true, nil)
		var pairs jsonTypedMembers
		v := jsonFieldRequest{quotes: &body, close: true, scalars: true, layout: true, pairs: &pairs}.read(raw)
		if quote.active != tc.active || body.active != tc.active || quote.record.Complete() != tc.complete || body.record.Complete() != tc.complete {
			t.Fatalf("prefilter %q %v/%v status %v/%v", raw, quote.active, body.active, quote.record.Status(), body.record.Status())
		}
		m := computeBytePresenceMask(raw)
		before := quote
		var a, b, d argumentFacts
		var ma, mb, md recordMatch
		p, ok := readArgumentView(raw, &ma, &a, &quote)
		q, ok2 := readArgumentView(raw, &mb, &b, &body)
		s, ok3 := readArgumentView(raw, &md, &d, nil)
		if a.ordinary != tc.ordinary || a != b || a != d || p != q || p != s || ok != ok2 || ok != ok3 || ma != mb || ma != md {
			t.Fatalf("argument %q ordinary %v/%v/%v proofs %v/%v/%v", raw, a, b, d, p, q, s)
		}
		indexed := jsonParserDifferentialIndexed(raw, &m, &quote)
		if want := jsonParserDifferentialMasked(raw, true, &m); indexed != want {
			t.Fatal(tc.raw, indexed, want)
		}
		if want, got := jsonParserDifferential(raw, true), jsonFieldDifferential(raw, nil, &v, nil); want != got {
			t.Fatal(tc.raw, want, got)
		}
		if before != quote {
			t.Fatal("a consumer mutated the input index")
		}
	}
}

func TestJSONArgumentIndexIsolation(t *testing.T) {
	var x quoteIndex
	for _, raw := range []string{"{\"user\":\"demo\"}", "{\"name\":\"blue\"}", "{\"user\":\"part", "{\"item\":\"soft\"}"} {
		b := []byte(raw)
		x.scan(b, false, false, false, nil)
		if x.active != strings.Contains(raw, "user") || x.record.Complete() != strings.HasSuffix(raw, "}") {
			t.Fatal(raw, x.active, x.record.Status())
		}
	}
	// A trimmed or decoded view with different bounds gets a local read.
	short := []byte("{\"x\":12}")
	before := x
	var a argumentFacts
	readArgumentView(short, nil, &a, &x)
	if !a.ordinary || x != before {
		t.Fatal("scope changed")
	}
	for _, d := range []int{11, 12, 23, 24, 64, 65} {
		b := []byte(strings.Repeat("[", d) + "\"blue?\"" + strings.Repeat("]", d))
		x.scan(b, false, false, false, nil)
		var f argumentFacts
		readArgumentView(b, nil, &f, &x)
		if f.ordinary != (d < 12) || (x.record.Status()&ragel.Overflow != 0) != (d > 64) {
			t.Fatal(d, f, x.record.Status())
		}
		// Unavailable records leave caller-owned facts untouched.
		f.ordinary = true
		readArgumentView(b, nil, &f, &x)
		if f.ordinary != (d < 12 || d >= 24) {
			t.Fatal(d, f)
		}
	}
}

func TestJSONArgumentIndexBudget(t *testing.T) {
	if size := reflect.TypeOf(quoteIndex{}).Size(); size > maxProofBytes {
		t.Fatal(size)
	}
	raw := []byte("{\"title\":\"February\",\"colors\":[\"blue\", \"red\"],\"n\":1.2e-3}")
	mask := computeBytePresenceMask(raw)
	if allocs := testing.AllocsPerRun(20, func() {
		var x quoteIndex
		if x.scan(raw, true, true, true, &mask).family != "" || x.requiresArgument(raw) {
			t.Fatal("unexpected activation")
		}
		if p := jsonParserDifferentialIndexed(raw, &mask, &x); p.family != "" {
			t.Fatal(p)
		}
	}); allocs != 0 {
		t.Fatal("indexed negative allocated", allocs)
	}
	t.Logf("quoteIndex=%d bytes", reflect.TypeOf(quoteIndex{}).Size())
}

func TestJSONArgumentIndexPairedProjection(t *testing.T) {
	for _, tc := range []struct {
		src                string
		different, flagged bool
	}{
		{"{\"n\":+2,\"note\":\"one\",\"note\":\"two\"}", true, true},
		{"{\"note\":\"one\",\"note\":\"two\",\"n\":+2}", true, true},
		{"{\"n\":+2,\"note\":\"one\",\"note\":\"one\"}", false, true},
		{"{\"a\":{\"label\":\"ink\"},\"a\":{\"label\":\"ink\"}}", false, false},
		{"{\"a\":[1,2],\"a\":[1, 2]}", true, false},
		{"{\"name\":\"a\\\"b\",\"name\":\"a\\\"b\"}", false, false},
		{"{\"n\":\"a\\\\u0001\",\"items\":[1e-310,2]}", false, false},
		{"{\"\\u006e\":1,\"n\":2}", false, false},
	} {
		b := []byte(tc.src)
		var q quoteIndex
		q.requiresArgument(b)
		if !q.record.Complete() {
			t.Fatal(tc.src)
		}
		before := q
		var pairs jsonTypedMembers
		got := jsonFieldRequest{quotes: &q, pairs: &pairs, scalars: true, layout: true, close: true}.read(b)
		if pairs.conflict != tc.different || (got.scalar.family != "") != tc.flagged || q != before {
			t.Fatalf("input %q different=%v flagged=%v", tc.src, pairs.conflict, got.scalar)
		}
	}
}
