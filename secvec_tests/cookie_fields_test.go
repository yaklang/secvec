package secvec_tests

import (
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	cookieplan "github.com/yaklang/secvec/plans/cookie"
	"github.com/yaklang/secvec/vecplan"
)

type cookieSlot struct {
	pair       ragel.ListPair
	status     ragel.GrammarStatus
	key, value ragel.FieldFacts
}
type cookieRun struct {
	slots  []cookieSlot
	events []ragel.GrammarEvent
	stats  ragel.GrammarStats
}

func cookieFields(t *testing.T, p *ragel.ListProgram, text string, stride, space int) cookieRun {
	t.Helper()
	var got cookieRun
	var dst ragel.ListProjection
	onEvent := func(e ragel.GrammarEvent) { got.events = append(got.events, e) }
	save := func(e ragel.ListEvent) {
		k, v := dst.Fields()
		got.slots = append(got.slots, cookieSlot{e.ListPair, e.Status, *k, *v})
	}
	var e ragel.ListEvent
	if stride == 0 {
		c := p.Read([]byte(text))
		var names ragel.ListNames
		if err := c.Project(plans.CookieText(), base, &dst, onEvent); err != nil {
			t.Fatal(err)
		}
		for c.Next(&e, &names, false) {
			save(e)
		}
		names.Reset()
	} else {
		var names ragel.ListNameStore
		names.Reset(make([]byte, space))
		r := p.Reader(&names)
		if err := r.Project(plans.CookieText(), base, &dst, onEvent); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < len(text); {
			b := []byte(text[i:min(i+stride, len(text))])
			n, ok := r.Next(b, false, false, &e)
			clear(b)
			if n <= 0 || n > len(b) {
				t.Fatalf("cursor at %d advanced by %d", i, n)
			}
			i += n
			if ok {
				save(e)
			}
		}
		if n, ok := r.Next(nil, true, false, &e); n != 0 {
			t.Fatal("drain consumed input")
		} else if ok {
			save(e)
		}
		if n, ok := r.Next(nil, true, false, &e); n != 0 || ok {
			t.Fatal("duplicate event at EOF")
		}
	}
	got.stats = dst.Stats()
	return got
}

// TestCookieFieldSeparation and TestCookieGrammarPropertyAcrossChunks.
// Check both component plans with and without borrowing the caller's data.
func TestFeatureCookieSlotOwnership(t *testing.T) {
	const text = "id=7; id=8; ID=9; note=blue%20sky; axios=(item); name=; solo; sum=2+3; a=b=c"
	keys := []string{"id", "id", "ID", "note", "axios", "name", "solo", "sum", "a"}
	values := []string{"7", "8", "9", "blue%20sky", "(item)", "", "", "2+3", "b=c"}
	for _, test := range []struct {
		name string
		p    *ragel.ListProgram
	}{{"full", cookieplan.Fields()}, {"screen", cookieplan.ScreenFields()}} {
		t.Run(test.name, func(t *testing.T) {
			ref := cookieFields(t, test.p, text, 0, 0)
			if len(ref.slots) != len(keys) {
				t.Fatalf("slots=%d", len(ref.slots))
			}
			for _, stride := range []int{1, 2, 7, len(text)} {
				if !reflect.DeepEqual(ref, cookieFields(t, test.p, text, stride, 128)) {
					t.Fatalf("slot, grammar, duplicate or accounting changed at stride %d", stride)
				}
			}
			start, raw, derived := 0, 0, 0
			for i, f := range ref.slots {
				k, v, p := f.key, f.value, f.pair
				end := start + len(keys[i])
				if p.Start != start || p.First != (i == 0) || p.Duplicate != (i == 1) || p.DuplicateUnknown ||
					k.RawStart != base+start || k.RawEnd != base+end || k.Role != plans.CookieName || k.Raw.Bytes != len(keys[i]) || k.Derived.View != ragel.RawView || k.Raw.Islands != 0 {
					t.Fatalf("slot=%d key role=%d span=[%d,%d) duplicate=%t unknown=%t", i, k.Role, k.RawStart, k.RawEnd, p.Duplicate, p.DuplicateUnknown)
				}
				raw += len(keys[i])
				if keys[i] == "solo" {
					if p.Equal != -1 || v != (ragel.FieldFacts{}) {
						t.Fatal("bare key inherited a value")
					}
				} else {
					if p.Equal != end || v.RawStart != base+end+1 || v.Role != plans.CookieValue || v.Derived.View != ragel.PercentView || v.Raw.Bytes != len(values[i]) || v.RawEnd != v.RawStart+len(values[i]) {
						t.Fatalf("slot=%d value role=%d span=[%d,%d)", i, v.Role, v.RawStart, v.RawEnd)
					}
					want := strings.ReplaceAll(values[i], "%20", " ")
					if v.Derived.Bytes != len(want) || v.Derived.Mask != vecplan.Payload([]byte(want)).Raw.Mask || v.Derived.Islands != 0 {
						t.Fatalf("slot=%d joined adjacent components or changed value", i)
					}
					if keys[i] == "sum" && (v.Derived.Expr.Last.Numerator != 5 || v.Derived.Expr.Last.Denominator != 1) {
						t.Fatal("form decoder leaked into cookie")
					}
					raw += len(values[i])
					derived += len(want)
					end += len(values[i]) + 1
				}
				if p.End != end {
					t.Fatalf("slot %d end %d want %d", i, p.End, end)
				}
				start = end + 2
			}
			s := ref.stats
			if s.Fields != 2*len(keys)-1 || s.RawBytes != raw || s.DerivedBytes != derived || s.JoinedBytes != derived-len(" sky") || s.MatcherSteps != raw+len(" sky") || s.Events != len(ref.events) {
				t.Fatalf("logical byte or event counts %+v, raw=%d derived=%d", s, raw, derived)
			}
		})
	}
}

func TestFeatureCookieNameBudget(t *testing.T) {
	// ListNameStore must hold the retained name AND the pending name.
	// The first "id" exhausts this store. No hash-only verdict is valid.
	short := cookieFields(t, cookieplan.Fields(), "id=7; colour=blue; colour=red; id=8", 1, 2)
	if len(short.slots) != 4 {
		t.Fatalf("short-store slots=%d", len(short.slots))
	}
	for i, f := range short.slots {
		if f.pair.Duplicate || f.pair.DuplicateUnknown != (i > 0) || (f.status&ragel.Overflow != 0) != (i > 0) {
			t.Fatalf("short-store slot %d duplicate=%t unknown=%t status=%d", i, f.pair.Duplicate, f.pair.DuplicateUnknown, f.status)
		}
	}
	// A long unknown key must not displace the known name. Allow capacity
	// for a second "id", still too short for either "colour".
	got := cookieFields(t, cookieplan.Fields(), "id=7; colour=blue; colour=red; id=8", 1, 4)
	if len(got.slots) != 4 {
		t.Fatalf("slots=%d", len(got.slots))
	}
	for i, f := range got.slots {
		unknown := i == 1 || i == 2
		if f.pair.DuplicateUnknown != unknown || f.pair.Duplicate != (i == 3) || (f.status&ragel.Overflow != 0) != unknown {
			t.Fatalf("slot %d duplicate=%t unknown=%t status=%d", i, f.pair.Duplicate, f.pair.DuplicateUnknown, f.status)
		}
	}
}

// TestCookieGrammarOwnsPhysicalLine and TestResponseCookieAttributesStayIsolated.
// Header grammar can shield a separator inside a quote, never a new line.
func TestFeatureCookieLineRecovery(t *testing.T) {
	const head = "GET / HTTP/1.1\r\nCookie: colour=\"a;b\"; theme=; id=1; id=2\r\nCookie: note=\"partial\r\nCookie: note=fetch(item)\r\n\r\n"
	m := checkFrame(t, plans.Request(), head)
	v := m.only(plans.CookieValue)
	want := []string{"\"a;b\"", "", "1", "2", "\"partial", "fetch(item)"}
	if len(v) != len(want) || m.status&(ragel.Invalid|ragel.Recovered) != ragel.Invalid|ragel.Recovered {
		t.Fatalf("values=%d status=%d", len(v), m.status)
	}
	for i, f := range v {
		if head[f.RawStart-base:f.RawEnd-base] != want[i] || vecplan.Project(f.Raw).Has(vecplan.NetworkCall) != (i == 5) {
			t.Fatalf("value %d crossed lines or lost its role", i)
		}
	}
	const reply = "HTTP/1.1 204 No Content\r\nSet-Cookie: id=7; Path=/; Secure\r\nSet-Cookie: id=8; SameSite=Lax\r\n\r\n"
	r := checkFrame(t, plans.Response(), reply+"next")
	if r.stats.Consumed != len(reply) || r.status != 0 || r.flags&plans.NoBody == 0 || len(r.only(plans.Body)) != 0 {
		t.Fatalf("framing consumed=%d status=%d flags=%d", r.stats.Consumed, r.status, r.flags)
	}
	got := r.only(plans.CookieName, plans.CookieValue, plans.AttributeName, plans.AttributeValue)
	names := []string{"id", "7", "Path", "/", "Secure", "id", "8", "SameSite", "Lax"}
	roles := []ragel.Role{plans.CookieName, plans.CookieValue, plans.AttributeName, plans.AttributeValue, plans.AttributeName, plans.CookieName, plans.CookieValue, plans.AttributeName, plans.AttributeValue}
	if len(got) != len(roles) {
		t.Fatalf("members=%d", len(got))
	}
	for i, f := range got {
		if f.Role != roles[i] || reply[f.RawStart-base:f.RawEnd-base] != names[i] {
			t.Fatalf("member %d wrong attribute scope", i)
		}
	}
}
