package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/plans/cookie"
)

func TestResponseCookieAttributesStayIsolated(t *testing.T) {
	req := []byte("GET / HTTP/1.1\r\nHost: example.org\r\nCookie: pref=a+b; theme=light\r\n\r\n")
	resp := []byte("HTTP/1.1 200 OK\r\nSet-Cookie: pref=blue; Path=/; Expires=Tue, 02 Mar 2032 12:00:00 GMT; Secure; HTTPOnly; secure\r\nsET-cOOKie: theme=dark; Path=/; SameSite=Lax; Secure\r\nContent-Length: 0\r\n\r\n")
	ws := new(secvec.FlowWorkspace)
	f := secvec.DissectHTTPInto(req, resp, ws)
	st := ws.ScanStats()
	if st.SetCookieFields != 2 || st.SetCookieAttributes != 8 || st.SetCookieDuplicateAttributes != 1 || st.SetCookieAnomalies != 0 || st.CookieDuplicates != 0 || st.Incomplete {
		t.Fatal(st)
	}
	for _, slot := range f.Params {
		if slot.Location == secvec.LocCookie && slot.Value != "a+b" && slot.Value != "light" {
			t.Fatal("response attribute became a request field")
		}
	}
	secvec.DissectHTTPInto(nil, []byte("HTTP/1.1 200 OK\r\nSet-Cookie: bare; attr=\"text\r\n\r\n"), ws)
	if got := ws.ScanStats(); got.SetCookieFields != 1 || got.SetCookieAnomalies != 2 || got.SetCookieDuplicateAttributes != 0 || got.Incomplete {
		t.Fatal(got)
	}
	secvec.DissectHTTPInto(req, nil, ws)
	if got := ws.ScanStats(); got.SetCookieFields|got.SetCookieAttributes|got.SetCookieAnomalies|got.SetCookieDuplicateAttributes != 0 {
		t.Fatal("stale response")
	}
}

func TestCookieGrammarOptionalValue(t *testing.T) {
	for _, v := range []string{"", "v", "a+b", "a=b", "abc/def", "abc//def", "a..b", "hello world", "entry%20note", "中文", "data\x00", strings.Repeat("z", 128), strings.Repeat("z", 129)} {
		raw := []byte("a=prior; b=" + v + "\t ; c=after")
		cur := cookieplan.Fields().Read(raw)
		var ev ragel.ListEvent
		if !cur.Next(&ev, nil, false) || ev.ExtraKnown {
			t.Fatal("early activation")
		}
		if !cur.Next(&ev, nil, true) {
			t.Fatal("missing current pair")
		}
		got := ev.ExtraKnown && ev.ExtraForms == 1 && ev.End > ev.Equal+1
		want := len(v) > 0 && len(v) <= 128 && cookieplan.OverflowCookieValue().Classify([]byte(v)) == 1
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
		var index ragel.ListNames
		batch := cookieplan.ScreenFields().Read(raw)
		var store ragel.ListNameStore
		var scratch [128]byte
		store.Reset(scratch[:])
		reader := cookieplan.ScreenFields().Reader(&store)
		for i, chunk := range [][]byte{raw[:cut], raw[cut:]} {
			for {
				var got, want ragel.ListEvent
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
		if batch.Next(new(ragel.ListEvent), &index, false) {
			t.Fatal("missing terminal event")
		}
	}
}

func TestCookieGrammarOwnsPhysicalLine(t *testing.T) {
	const req = "GET /hello HTTP/1.1\r\nCookie:  id=abc; abc=a b ; id=def  \t\r\nCookie: other=ok\r\nHost: example.test\r\n\r\n"
	for _, g := range []*ragel.ListProgram{cookieplan.Fields(), cookieplan.ScreenFields()} {
		var h plans.Head
		var start plans.StartLine
		var field ragel.PropertyLine
		var ctl plans.Control
		var ids ragel.ListNames
		var key [48]byte
		_, rest := h.SplitStart(plans.RequestHead(), []byte(req), &start)
		cur := g.Read(nil)
		pairs, dups, fields := 0, 0, 0
		for len(rest) > 0 {
			block := rest
			var ln []byte
			ln, rest, _ = h.OpenHeader(block, key[:], false, &field, &ctl, &cur)
			if cur.Active() != (field.Role == plans.HeaderCookie) {
				t.Fatal("cookie role dispatched via an independent header scan")
			}
			if cur.Active() {
				fields++
				var event ragel.ListEvent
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
			if field.Role == plans.HeaderHost && string(field.Value(ln)) != "example.test" {
				t.Fatal("adjacent header")
			}
		}
		if pairs != 4 || fields != 2 || dups != 1 {
			t.Fatalf("%d %d %d", pairs, fields, dups)
		}
	}
}
