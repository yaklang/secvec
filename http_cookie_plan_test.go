package secvec

import (
	"fmt"
	"github.com/yaklang/minirehs/ragel"
	"strings"
	"testing"
)

func TestCookieFieldSeparation(t *testing.T) {
	b := &httpParamBatch{regions: &httpRegionBudget{screen: true}, views: &httpParamViews{}}
	b.init()
	var index ragel.CookieNames
	first := " id=a+b%3Bc==; id=2; ID=3; x=\"a;b\"; =z; p.Upper=live; constructor=1"
	_, anomaly := projectCookiePairs([]byte(first), nil, "", b, 24, &index)
	if anomaly || b.stats.CookieDuplicates != 1 || b.stats.CookieAnomalies != 1 || b.stats.CookieFragments != 2 {
		t.Fatalf("bad counts %+v", b.stats)
	}
	if string(b.rawSlices[0]) != "a+b%3Bc==" || b.slots[0].value != "a+b%3Bc==" ||
		string(b.rawSlices[len(b.rawSlices)-1]) != "constructor=1" || b.views.fields[len(b.views.fields)-1].component != httpPair {
		t.Fatal("changed cookie spelling or key role")
	}
	if len(b.identifiers) != 1 || b.identifiers[0].name != "p.Upper" {
		t.Fatal("identifier mismatch")
	}
	_, anomaly = projectCookiePairs([]byte("id=4; Location: example"), nil, "", b, 24, &index)
	if !anomaly || b.stats.CookieDuplicates != 2 || b.stats.CookieFragments != 3 {
		t.Fatal("across field index")
	}
	index.Reset()
	projectCookiePairs([]byte("id=5"), nil, "", b, 24, &index)
	if b.stats.CookieDuplicates != 2 {
		t.Fatal("duplicate leaked to next request")
	}
}

func TestCookieFieldIndexDoesNotLimitFraming(t *testing.T) {
	b := &httpParamBatch{regions: &httpRegionBudget{screen: true}, views: &httpParamViews{}}
	b.init()
	var raw strings.Builder
	for i := 0; i < 75; i++ {
		fmt.Fprintf(&raw, "field%d=abcdefgh; ", i)
	}
	n, _ := extractCookiePairs([]byte(raw.String()), nil, "", b, 24)
	if n != 75 || !b.stats.CookieNamesIncomplete || b.stats.CookieFragments != 0 || len(b.slots) != 75 || b.stats.Incomplete {
		t.Fatalf("n=%d slots=%d stats=%+v", n, len(b.slots), b.stats)
	}
	for i, m := range b.views.fields {
		if i >= len(b.views.cookieMask) && m.cookieProjection != 0 {
			t.Fatal("stale facts after capacity")
		}
	}
}

func TestCookieValueStamp(t *testing.T) {
	for _, body := range []string{"opaque0123", "word%2Bword", "abcd+word", strings.Repeat("N", 345), strings.Repeat("y", 2080), "中文文字", "field==", "alpha   "} {
		s := "K=" + body + "; K2=safe=+==; abc.AAA=valid"
		b := &httpParamBatch{regions: &httpRegionBudget{screen: true}, views: &httpParamViews{}}
		b.init()
		extractCookiePairs([]byte(s), nil, "", b, 24)
		b.flushIdentifiers()
		for i, m := range b.views.fields {
			if m.cookieProjection == 0 {
				continue
			}
			if m.identifier || m.component != httpValueOnly {
				t.Fatal("unrelated projection")
			}
			classes, mask := cookieForms.ClassifyWithMask(b.rawSlices[i])
			if p := b.views.cookieMask[m.cookieProjection-1]; p[0] != mask[0] || p[1] != mask[1] {
				t.Fatal("wrong raw mask")
			}
			if m.wireForm != 0 && m.wireForm != formChecked|uint16(classes) {
				t.Fatal("wrong role forms")
			}
		}
	}
}

func TestCookieAssignmentDoesNotUseNeighbourLength(t *testing.T) {
	for _, tail := range []string{"", "; next=" + strings.Repeat("word", 20)} {
		b := &httpParamBatch{regions: &httpRegionBudget{screen: true}, views: &httpParamViews{}}
		b.init()
		extractCookiePairs([]byte("k=%7B%22onx=blue%7D"+tail), nil, "", b, 24)
		if b.views.fields[0].eventCandidate {
			t.Fatal("short field borrowed length from its neighbour")
		}
	}
}

func TestResponseCookieAttributesStayIsolated(t *testing.T) {
	req := []byte("GET / HTTP/1.1\r\nHost: example.org\r\nCookie: pref=a+b; theme=light\r\n\r\n")
	resp := []byte("HTTP/1.1 200 OK\r\nSet-Cookie: pref=blue; Path=/; Expires=Tue, 02 Mar 2032 12:00:00 GMT; Secure; HTTPOnly; secure\r\nsET-cOOKie: theme=dark; Path=/; SameSite=Lax; Secure\r\nContent-Length: 0\r\n\r\n")
	ws := new(FlowWorkspace)
	f := DissectHTTPInto(req, resp, ws)
	st := ws.ScanStats()
	if st.SetCookieFields != 2 || st.SetCookieAttributes != 8 || st.SetCookieDuplicateAttributes != 1 || st.SetCookieAnomalies != 0 || st.CookieDuplicates != 0 || st.Incomplete {
		t.Fatal(st)
	}
	for _, slot := range f.Params {
		if slot.Location == LocCookie && slot.Value != "a+b" && slot.Value != "light" {
			t.Fatal("response attribute became a request field")
		}
	}
	DissectHTTPInto(nil, []byte("HTTP/1.1 200 OK\r\nSet-Cookie: bare; attr=\"text\r\n\r\n"), ws)
	if got := ws.ScanStats(); got.SetCookieFields != 1 || got.SetCookieAnomalies != 2 || got.SetCookieDuplicateAttributes != 0 || got.Incomplete {
		t.Fatal(got)
	}
	DissectHTTPInto(req, nil, ws)
	if got := ws.ScanStats(); got.SetCookieFields|got.SetCookieAttributes|got.SetCookieAnomalies|got.SetCookieDuplicateAttributes != 0 {
		t.Fatal("stale response")
	}
}

// TestCookieGrammarRoleParity compares the compiled role with the legacy
// terminal predicate on complete, unassigned fragments. A name, a value
// and the first unkeyed fragment have different meanings.
func TestCookieGrammarRoleParity(t *testing.T) {
	for _, s := range []string{
		"whoami", "WhoAmI", "printenv", "id", "preview", "foo bar", "foo\tbar", "whoami=note", "name=whoami",
		"    whoami    ", "a%3Bwhoami", "literal%20word", "plain\t", "=value", "ID", "a\x00b", strings.Repeat("long text ", 60),
	} {
		for _, prefix := range []string{"", "; ", "a=v; ", " ; ; "} {
			raw := []byte(prefix + s + ";tail=untouched")
			cur := screenCookieFields.Read(raw)
			var ev ragel.CookieEvent
			for cur.Next(&ev, nil, false) {
				chunk := raw[ev.Start:ev.End]
				expected := !ev.First && ev.Equal < 0 && orphanOperation(chunk)
				actual := !ev.First && ev.Equal < 0 && fragmentOperation(chunk, ev.Has(cookieTerminal))
				if actual != expected || (ev.First || ev.Equal >= 0) && ev.Has(cookieTerminal) {
					t.Fatalf("bad declaration at [%d,%d) for %q", ev.Start, ev.End, raw)
				}
			}
		}
	}
}

func TestCookieGrammarOptionalValue(t *testing.T) {
	for _, v := range []string{"", "v", "a+b", "a=b", "abc/def", "abc//def", "a..b", "hello world", "entry%20note", "中文", "data\x00", strings.Repeat("z", 128), strings.Repeat("z", 129)} {
		raw := []byte("a=prior; b=" + v + "\t ; c=after")
		cur := cookieFields.Read(raw)
		var ev ragel.CookieEvent
		if !cur.Next(&ev, nil, false) || ev.ExtraKnown {
			t.Fatal("early activation")
		}
		if !cur.Next(&ev, nil, true) {
			t.Fatal("missing current pair")
		}
		got := ev.ExtraKnown && ev.ExtraForms == 1 && ev.End > ev.Equal+1
		want := len(v) > 0 && len(v) <= 128 && overflowCookieValue.Classify([]byte(v)) == 1
		if got != want {
			t.Fatalf("wrong value class for %q", v)
		}
		if !cur.Next(&ev, nil, false) || ev.ExtraKnown || ev.ExtraForms != 0 {
			t.Fatal("classifier leaked into next pair")
		}
	}
}

func TestCookieGrammarPropertyAcrossChunks(t *testing.T) {
	raw := []byte("theme=light; k=one%3Btwo; whoami; k=two; z=\"v\"; trailing")
	for cut := 0; cut <= len(raw); cut++ {
		var index ragel.CookieNames
		batch := screenCookieFields.Read(raw)
		var store ragel.CookieNameStore
		var scratch [128]byte
		store.Reset(scratch[:])
		reader := screenCookieFields.Reader(&store)
		for i, chunk := range [][]byte{raw[:cut], raw[cut:]} {
			for {
				var got, want ragel.CookieEvent
				n, ok := reader.Next(chunk, i == 1, false, &got)
				chunk = chunk[n:]
				if !ok {
					break
				}
				if !batch.Next(&want, &index, false) || got != want {
					t.Fatalf("at cut %d got %+v want %+v", cut, got, want)
				}
			}
		}
		if batch.Next(new(ragel.CookieEvent), &index, false) {
			t.Fatal("missing terminal event")
		}
	}
}

func TestCookieGrammarOwnsPhysicalLine(t *testing.T) {
	const req = "GET /hello HTTP/1.1\r\nCookie:  id=abc; abc=a b ; id=def  \t\r\nCookie: other=ok\r\nHost: example.test\r\n\r\n"
	for _, g := range []*ragel.CookieGrammar{cookieFields, screenCookieFields} {
		var h ragel.HTTPHead
		var start ragel.StartLine
		var field ragel.HeaderLine
		var ctl ragel.HTTPControl
		var ids ragel.CookieNames
		var key [48]byte
		_, rest := h.SplitStart(requestHTTPPlan, []byte(req), &start)
		cur := g.CookieHeaders()
		pairs, dups, fields := 0, 0, 0
		for len(rest) > 0 {
			block := rest
			var ln []byte
			ln, rest, _ = h.OpenHeader(block, key[:], false, &field, &ctl, &cur)
			if cur.InHeader() != (field.Role == hdrCookie) {
				t.Fatal("cookie role dispatched via an independent header scan")
			}
			if cur.InHeader() {
				fields++
				var event ragel.CookieEvent
				for cur.Next(&event, &ids, false) {
					if event.Duplicate {
						dups++
					}
					pairs++
				}
				ln, rest = h.CloseCookie(block, &field, &cur)
				if fields == 1 && string(field.Value(ln)) != "id=abc; abc=a b ; id=def" {
					t.Fatal("value trim")
				}
			}
			if field.Role == hdrHost && string(field.Value(ln)) != "example.test" {
				t.Fatal("adjacent header")
			}
		}
		if pairs != 4 || fields != 2 || dups != 1 {
			t.Fatalf("%d %d %d", pairs, fields, dups)
		}
	}
}

// Check committed roles before the first value observer runs. A bare
// fragment has no raw name, even next to an identically spelled pair.
func TestCookieNameRolesBeforeAdmission(t *testing.T) {
	for _, key := range []string{"next", "GOTO", "Success-To", "image", "content", "Content", "meta.@type", "meta.@Type", "ab[PROTOTYPE][", "__PROTO__", "__PROTO__x", "prototypeConstructor", "nex\xffT", "a.class.module.classLoader.field", "Target_UrL", "p.Upper"} {
		raw := []byte(key + "=1; " + key + "; ok=two; " + key + "=3")
		b := &httpParamBatch{regions: &httpRegionBudget{screen: true}, views: &httpParamViews{}}
		b.init()
		extractCookiePairs(raw, raw, string(raw), b, 32)
		b.flushIdentifiers()
		if len(b.slots) < 4 {
			t.Fatalf("missing fields for %q", key)
		}
		for i, slot := range b.slots {
			m := &b.views.fields[i]
			if i == 1 {
				if m.nameBinding != 0 || m.nameUses != 0 {
					t.Fatalf("fragment borrowed key evidence for %q", key)
				}
				continue
			}
			want, uses := bindingOf(slot.name), keyUses(nameForms.Classify([]byte(slot.name)))
			if m.nameBinding != want || m.nameUses != uses {
				t.Fatalf("%q index %d: got (%x,%x) want (%x,%x)", key, i, m.nameBinding, m.nameUses, want, uses)
			}
		}
	}
}

func TestCookieProjectedKey(t *testing.T) {
	for _, word := range []string{"class.", "classLoader", "Constructor", "prototype", "__proto__", "brackets[]", "almost-Prototyp", "catalogue"} {
		for _, lead := range []string{"", "G", "%7B%22", "a ", "x~y1", "~A%25", "%25", "tag-"} {
			b := &httpParamBatch{regions: &httpRegionBudget{screen: true}, views: &httpParamViews{}}
			b.init()
			raw := []byte("K=" + lead + strings.ToUpper(word) + "X; K=neutral; t=next----; K=section")
			extractCookiePairs(raw, nil, "", b, 24)
			b.flushIdentifiers()
			for i, m := range b.views.fields {
				if m.identifier || m.component != httpValueOnly {
					continue
				}
				v := b.rawSlices[i]
				mask := computeBytePresenceMask(v)
				bits, _ := prototypeOnly.MatchesMasked(v, &mask)
				if m.containsKey(v, &mask, false) != (bits&1 != 0) || m.containsKey(v, &mask, true) != hasPrototypeBytesFoldMasked(v, &mask) {
					t.Fatalf("key evidence %q %d", word, i)
				}
				if m.cookieProjection == 0 {
					continue
				}
				if m.wireForm&formChecked != 0 && (m.wireForm&formContainsKey != 0) != (bits&1 != 0) {
					t.Fatal("wire fact mismatch")
				}
			}
		}
	}
}
