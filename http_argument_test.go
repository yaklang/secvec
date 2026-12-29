//go:build minirehs_regions

package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Admission is bounded. It must not turn a popular business word into
// an invitation to parse syntax on all of its occurrences.
func TestArgumentAdmission(t *testing.T) {
	for _, s := range []string{"catalog-one", "category-list", "directory", "systematic", "order=10", "android", "/settings", "123456789", "ordinary", "11.7.0", "selector-name", strings.Repeat(" ", fieldplan.MaxArgumentBytes+1)} {
		if argumentCandidate(LocQuery, &httpFieldMeta{}, []byte(s)) != 0 {
			t.Errorf("unnecessary candidate length=%d", len(s))
		}
	}
	for _, m := range []httpFieldMeta{{identifier: true}, {component: httpNameOnly}, {component: httpPair}, {broken: true}, {conflict: true}, {truncated: true}, {noTrack: true}, {filename: true}, {literal: true}, {overflow: true}} {
		if argumentCandidate(LocQuery, &m, []byte("dir C:\\work")) != 0 {
			t.Errorf("admitted metadata %+v", m)
		}
	}
}

func TestArgumentPrefixDispatch(t *testing.T) {
	// Exercise both grammars on raw words. Two words can have the same
	// prefix, and even the same length, without the same continuation.
	for _, group := range []struct {
		words string
		want  ragel.SyntaxLanguage
	}{
		{"and as backup if or restore select where", ragel.SyntaxSQL},
		{"bash dash dir doas env exec ksh ls nice nohup passthru setsid sh sudo system time zsh", ragel.SyntaxTokens},
	} {
		for _, word := range strings.Fields(group.words) {
			for _, sep := range []byte{' ', '\t', '(', '%', '=', '\\'} {
				b := []byte(strings.ToUpper(word) + string(sep) + "item")
				if got := argumentCandidate(LocCookie, &httpFieldMeta{}, b); got != group.want {
					t.Fatalf("%s separator %q selected %d, want %d", word, sep, got, group.want)
				}
				// A non-letter alias in the second byte has the same index.
				b[1] ^= 0x80
				if got := argumentCandidate(LocCookie, &httpFieldMeta{}, b); got != 0 {
					t.Fatalf("fold collision for %s selected %d", word, got)
				}
			}
		}
	}
	for _, tc := range []struct {
		value string
		want  ragel.SyntaxLanguage
	}{
		{"if x", 0}, {"andx item", 0}, {"%61nd item", 0},
		{"%61bc#", ragel.SyntaxSQL}, {"1abc#", 0},
		{"time value%3e", ragel.SyntaxJavaScript}, {"time value#", ragel.SyntaxSQL},
	} {
		if got := argumentCandidate(LocQuery, &httpFieldMeta{}, []byte(tc.value)); got != tc.want {
			t.Fatalf("%q selected %d, want %d", tc.value, got, tc.want)
		}
	}
}

func TestLongPathProofBudget(t *testing.T) {
	plain := strings.Repeat("a", fieldplan.MaxArgumentBytes+1)
	for _, x := range []string{plain, ".abc" + plain, ".x" + plain, "%2e%20" + plain, "./" + strings.Repeat("a", maxPathArgumentBytes)} {
		if argumentCandidate(LocQuery, &httpFieldMeta{}, []byte(x)) != 0 {
			t.Fatal("unexpected extended budget")
		}
	}
	f, cfg, w := screenWorker(t)
	prefix := strings.Repeat(".%2F", 540)
	for _, mode := range []HTTPStructureOptions{
		{}, {Mode: HTTPStructureAll}, {Mode: HTTPStructureAdaptive},
		{Mode: HTTPStructureAll, Track: ragel.SyntaxOptions{MaxBytes: 64, MaxTokens: 4}},
		{Mode: HTTPStructureAll, Track: ragel.SyntaxOptions{MaxBytes: maxPathArgumentBytes, MaxTokens: maxPathArgumentBytes}}, {},
	} {
		if err := w.SetStructureOptions(mode); err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			value string
			proof bool
		}{
			{prefix + "etc/hosts", true},
			{prefix + "catalog/hosts", false},
			{prefix + "etc/hostnames", false},
			{prefix + "etc/hosts/other", false},
			{prefix + "etc&other=hosts", false},
			{prefix + "etc/hosts%", false},
		} {
			r, err := f.ScreenInto([]byte("GET /lookup?src="+c.value+" HTTP/1.1\r\nHost: example.test\r\n\r\n"), cfg, nil, w)
			if err != nil || (r.Evidence.Kind == HTTPBehaviorSystemPath) != c.proof || c.proof && (!r.Alert || r.Incomplete || r.Evidence.Location != LocQuery) {
				t.Fatalf("mode=%d size=%d proof=%v got=%v err=%v", mode.Mode, len(c.value), c.proof, r.Evidence, err)
			}
		}
	}
}

func TestArgumentOperandOrder(t *testing.T) {
	// Roles only. Moving the reader across an unrelated operand, or
	// inserting a gap in the path, must break the relation.
	for _, tc := range []struct {
		tokens []byte
		gap    int
		ok     bool
	}{
		{[]byte{';', argReader, '/', argConfig, '$', argName, '/', argPrivateFile}, 2, true},
		{[]byte{';', argReader, '/', argConfig, '$', argName, '/', argPrivateFile}, 4, false},
		{[]byte{';', argReader, argName, '/', argConfig, '$', argName, '/', argPrivateFile}, 2, false},
		{[]byte{';', argReader, '/', argName, '$', argName, '/', argPrivateFile}, 2, false},
		{[]byte{';', argReader, '/', argConfig, '$', argName, '/', argName}, 2, false},
		{[]byte{'&', argNetwork, argInventory}, 2, true},
		{[]byte{'&', argNetwork, argInventory, argName}, 2, false},
		{[]byte{argName, argNetwork, argInventory}, 2, false},
	} {
		var a argumentState
		for i, c := range tc.tokens {
			// The synthetic token has no text. Supply the same gap bit
			// and byte positions a committed token would have carried.
			if i == tc.gap {
				a[argGaps] |= 1 << i
			}
			a.accept(ragel.SyntaxToken{}, c)
		}
		if a.command() != tc.ok {
			t.Errorf("tokens=%v gap=%d", tc.tokens, tc.gap)
		}
	}
}

// Bind the compared result, not the presence of several operations on
// the same row. Use a mock role for the conversion and catalog tests.
func TestArgumentSQLBindings(t *testing.T) {
	s, err := ragel.NewSyntaxState(ragel.SyntaxOptions{Languages: ragel.SyntaxSQL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.SetTokenReducer(func(r *ragel.TokenRegisters, t ragel.SyntaxToken) {
		c := argumentClass(t)
		switch {
		case t.EqualFold("pack"):
			c = argAggregate
		case t.EqualFold("listing"):
			c = argCatalog
		case t.EqualFold("save"):
			c = argCopy
		}
		(*argumentState)(r).accept(t, c)
	})
	for _, tc := range []struct {
		text  string
		match bool
	}{
		{"and choose(price<(select max(round(amount))),7)", true},
		{"and choose(price<hex(substr(lower(label),1,2)),7)", true},
		{"and choose(price<substr(lower(label),1,2),hex(code))", false},
		{"and choose(price<hex(code),substr(lower(label),1,2))", false},
		{"and choose(price<7,(select max(round(amount))))", false},
		{"and choose(price<7,hex(substr(lower(label),1,2)))", false},
		{"and choose(price<(select max(round(amount))),7", false},
		{"select pack(label(title)) from store.listing", true},
		{"select pack(label(title)) from store.book", false},
		{"select label(title) from store.listing", false},
		{"select pack(label(title)) from listing", false},
		{"select * from books; save draft to /reports/today;", true},
		{"select * from books; save draft to reports/today;", false},
		{"select * from books; save draft to /reports/today; note", false},
		{"select * from books; save draft to /reports /today;", false},
		{"select * from books", false},
		{"select count(item) from reports.tables", false},
		{"select sum(price) from shop.items where category=3", false},
		{"5 || lpad(title,3,0)", false},
	} {
		b := []byte(tc.text)
		for i := 0; i <= len(b); i++ {
			s.Reset()
			s.Push(b[:i])
			s.Push(b[i:])
			v := s.Finish()
			got := (*argumentState)(s.Reduction()).predicate(&v.SQL)
			if got != tc.match {
				t.Errorf("cut %d %q got %t, bindings %+v", i, tc.text, got, v.SQL.Bindings)
				break
			}
		}
	}
}

func TestFragmentRelations(t *testing.T) {
	s, _ := ragel.NewSyntaxState(ragel.SyntaxOptions{Languages: argumentWeb}, nil)
	// Assign roles to harmless rendering functions to test the relation
	// separately from the production token dictionary.
	s.SetTokenReducer(func(r *ragel.TokenRegisters, t ragel.SyntaxToken) {
		a := (*argumentState)(r)
		if t.EqualFold("paint") {
			a.accept(t, argDialog)
			return
		}
		if t.EqualFold("size") {
			a.accept(t, argDynamic)
			return
		}
		reduceScriptFragment(r, t)
	})
	for _, test := range []struct {
		expr  string
		valid bool
	}{
		{"[width=size(paint(3))]", true},
		{"[width=size(3),paint(3)]", false},
		{"[width=paint(size(3))]", false},
		{"[width=size('paint(3)')]", false},
		{"[width=size(paint(3),2)]", false},
		{"[width=size(paint(3)]", false},
		{"size(paint(3))", false},
		{"text:exp/*layout*/ression(paint(2))>", true},
		{"text:exp/*layout*/ ression(paint(2))>", false},
		{"text:exp/*layout* /ression(paint(2))>", false},
		{"text:exp /*layout*/ression(paint(2))>", false},
		{"text:exp/**/re/**/ssion(paint(2))>", true},
		{"text:expression(paint(2))>", false},
		{"text:exp/**/ression(3);paint(2)>", false},
	} {
		b := []byte(test.expr)
		for cut := 0; cut <= len(b); cut++ {
			s.Reset()
			s.Push(b[:cut])
			s.Push(b[cut:])
			v := s.Finish()
			a := (*argumentState)(s.Reduction())
			if a.scriptFragment(&v.JavaScript) != test.valid {
				t.Fatalf("%q cut=%d calls=%d nested=%d", test.expr, cut, v.JavaScript.Calls, v.JavaScript.NestedCalls)
			}
		}
	}
}
