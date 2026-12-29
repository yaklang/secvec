package secvec_tests

import (
	"hash/fnv"
	"math"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// Exercise the declared property reducer independently of the whole-message
// machine. Reuse the first chunk immediately and leave the next line unread.
func legacyPropertyCuts(t *testing.T, p *plans.Direction, raw string, limit int, check func(ragel.PropertyEvent, ragel.PropertyFacts)) {
	t.Helper()
	const base = 97
	data := []byte(raw + "Next: blue\r\n")
	for cut := 0; cut < len(raw); cut++ {
		var r ragel.PropertyReader
		if err := r.Reset(p.Properties(), base, limit, nil); err != nil {
			t.Fatal(err)
		}
		var e ragel.PropertyEvent
		var f ragel.PropertyFacts
		first := append([]byte(nil), data[:cut]...)
		n, ok, err := r.Next(first, false, &e, &f)
		clear(first)
		if n != cut || ok || err != nil || r.Status()&ragel.Partial == 0 {
			t.Fatalf("cut %d: premature commit %v, used %d, status %d, err %v", cut, ok, n, r.Status(), err)
		}
		if n, ok, err = r.Next(nil, false, &e, &f); n != 0 || ok || err != nil {
			t.Fatalf("cut %d: empty feed committed a field", cut)
		}
		n, ok, err = r.Next(data[cut:], true, &e, &f)
		if n+cut != len(raw) || !ok || err != nil || e.Start != base || e.End != base+len(strings.TrimRight(raw, "\r\n")) || e.Next != base+len(raw) || !e.Terminated {
			t.Fatalf("cut %d: wrong boundary %+v, used %d, err %v", cut, e, n, err)
		}
		check(e, f)
	}
}

func TestLegacyHeaderLengthCuts(t *testing.T) {
	const bad = ragel.Invalid | ragel.Recovered
	for _, tc := range []struct {
		name, value             string
		limit, number           int
		leading, invalid, large bool
		status                  ragel.GrammarStatus
	}{
		{"leading", "001", 15, 1, true, false, false, 0},
		{"empty", "", 15, 0, false, false, false, bad},
		{"gap", "3 0", 15, 3, false, true, false, bad},
		{"over-limit", "92", 15, 92, false, false, true, ragel.Overflow},
		{"saturate", "9999999999999999999999999999", -1, math.MaxInt, false, false, true, ragel.Overflow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const prefix = "Content-Length:\t"
			legacyPropertyCuts(t, plans.RequestHead(), prefix+tc.value+"\r\n", tc.limit, func(e ragel.PropertyEvent, f ragel.PropertyFacts) {
				if e.Role != plans.HeaderContentLength || !e.Valid || e.ValueStart != e.Start+len(prefix) || e.ValueEnd-e.ValueStart != len(tc.value) ||
					f.Length != tc.number || f.InvalidLength != tc.invalid || f.LeadingZero != tc.leading || f.TooLarge != tc.large || f.Status != tc.status {
					t.Fatalf("value [%d,%d), length %d, invalid %v, leading zero %v, large %v, status %d", e.ValueStart, e.ValueEnd, f.Length, f.InvalidLength, f.LeadingZero, f.TooLarge, f.Status)
				}
			})
		})
	}
}

func TestLegacyHeaderKeysAndRecovery(t *testing.T) {
	var buf [32]byte
	var key ragel.PropertyLine
	p := plans.RequestHeaderPlan()
	for _, tc := range []struct {
		line, name, value string
		role              ragel.Role
		valid, nul        bool
		mark              uint16
	}{
		{"HoSt: example.test", "HoSt", "example.test", plans.HeaderHost, true, false, 0},
		{"Accept:\t text/plain; q=1  ", "Accept", "text/plain; q=1", plans.HeaderAccept, true, false, plans.MarkParameter},
		{"New-Item: 三", "New-Item", "三", 0, true, false, 0},
		{"Other:   blue:two  ", "Other", "blue:two", 0, true, false, 0},
		{" Other\t:  book ", "Other", "book", 0, false, false, 0},
		{"Other: new\x00word", "Other", "new\x00word", 0, true, true, 0},
		{"missing", "", "", 0, false, false, 0},
	} {
		line, rest, lower := p.Split([]byte(tc.line+"\r\r\nNext"), buf[:], true, &key)
		hash := uint64(0)
		if tc.name != "" {
			h := fnv.New64a()
			h.Write([]byte("H:" + strings.ToLower(tc.name)))
			hash = h.Sum64()
		}
		if string(line) != tc.line || string(rest) != "Next" || string(key.Raw(line)) != tc.name || string(key.Value(line)) != tc.value ||
			key.Role != tc.role || key.HasNUL != tc.nul || key.Valid != tc.valid || key.ValueTags != tc.mark || key.Hash != hash {
			t.Errorf("%q: key %+v, rest %q", tc.line, key, rest)
		}
		if key.ID == 0 && string(lower) != strings.ToLower(tc.name) || key.ID != 0 && lower != nil {
			t.Errorf("%q: unexpected materialized name %q", tc.line, lower)
		}
	}
}

func TestLegacySetCookieAttributes(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		want        ragel.ParameterFacts
	}{
		{"primary-is-not-attribute", "path = \"a+b%3B=c\" ; Path=/; EXPIRES=Tue, 02 Mar 2032 12:00:00 GMT; Secure;HttpOnly;path=/a; Extension=quiet", ragel.ParameterFacts{Attributes: 6, Duplicates: 1}},
		{"case-fold", "a=b;secure;path=/;SECURE; x=y", ragel.ParameterFacts{Attributes: 4, Duplicates: 1}},
		{"missing-assignment", "bare; Path=/", ragel.ParameterFacts{Attributes: 1, Malformed: 1}},
		{"empty-last", "a=;", ragel.ParameterFacts{Malformed: 1}},
		{"bad-edges", " =x; a b=z;none=\"a; x=\x00;secure;secure;", ragel.ParameterFacts{Attributes: 5, Duplicates: 1, Malformed: 5}},
		{"unicode", "a=中; Path= 空 格; path=/", ragel.ParameterFacts{Attributes: 2, Duplicates: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			legacyPropertyCuts(t, plans.ResponseHead(), "Set-Cookie: \t"+tc.value+"\r\n", -1, func(e ragel.PropertyEvent, f ragel.PropertyFacts) {
				if e.Role != plans.HeaderSetCookie || f.Parameters != tc.want {
					t.Fatalf("role %d, got %+v, want %+v", e.Role, f.Parameters, tc.want)
				}
			})
		})
	}
}

// A reused Head must make the body choice from this message's committed
// properties only. An ambiguous media selector leaves the answer unknown.
func TestLegacyHeadFraming(t *testing.T) {
	const request = "POST / HTTP/1.1\r\n"
	const reply = "HTTP/1.1 200 OK\r\n"
	const media = "Content-Type: APPLICATION/JSON\r\n"
	const recovered = ragel.Invalid | ragel.Recovered
	var h plans.Head
	var row plans.StartLine
	var key ragel.PropertyLine
	var ctl plans.Control
	var scratch [32]byte
	for _, tc := range []struct {
		name        string
		p           *plans.Direction
		head        string
		mode        plans.Framing
		json, known bool
		status      ragel.GrammarStatus
	}{
		{"json", plans.RequestHead(), request + media + "Content-Length: 3\r\n", plans.Fixed, true, true, 0},
		{"conflicting-media", plans.RequestHead(), request + media + "Content-Type: text/plain\r\n", plans.NoEntity, false, false, recovered},
		{"blank-media", plans.RequestHead(), request + "Content-Type: \r\nNotes: foo\r\n", plans.NoEntity, false, false, recovered},
		{"chunked", plans.RequestHead(), request + "Transfer-Encoding: Chunked\r\n", plans.ChunkFrames, false, true, 0},
		{"unknown-transfer", plans.RequestHead(), request + "Transfer-Encoding: unknown\r\n", plans.Ambiguous, false, true, recovered},
		{"plain", plans.ResponseHead(), reply + "Notes: road\r\n", plans.CloseDelimited, false, true, 0},
		{"no-body", plans.ResponseHead(), "HTTP/1.1 204 OK\r\n", plans.NoEntity, false, true, 0},
		{"not-modified", plans.ResponseHead(), "HTTP/1.1 304 Not Modified\r\n", plans.NoEntity, false, true, 0},
		{"mixed", plans.RequestHead(), request + "Content-type: text/plain\nContent-Length: 6\r\n", plans.Fixed, false, true, recovered},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(tc.head + "\r\nrest")
			run := func() {
				_, rest := h.SplitStart(tc.p, raw, &row)
				for {
					if len(rest) == 0 || h.Framing != plans.Undecided {
						t.Fatal("premature end of headers")
					}
					line, tail, _ := h.SplitHeader(rest, scratch[:], false, &key, &ctl)
					if len(tail) >= len(rest) {
						t.Fatal("header reader made no progress")
					}
					rest = tail
					if len(line) == 0 {
						break
					}
				}
				if string(rest) != "rest" || h.Next != len(tc.head)+2 {
					t.Fatalf("head ended at %d, remainder %q", h.Next, rest)
				}
			}
			if n := testing.AllocsPerRun(32, run); n != 0 {
				t.Errorf("head allocated %g times", n)
			}
			json, known := h.Body.Get(plans.EntityJSON)
			if h.Framing != tc.mode || h.Status != tc.status || json != tc.json || known != tc.known {
				t.Fatalf("framing %d, status %d, JSON %v (known %v), media %+v", h.Framing, h.Status, json, known, h.Media)
			}
			if strings.Contains(tc.head, media) && (!h.Media.Present || h.Media.Start != len(request+"Content-Type: ") || h.Media.End != len(request+media)-2) {
				t.Fatalf("lost first media origin %+v", h.Media)
			}
		})
	}
}

func TestLegacyHeaderColumns(t *testing.T) {
	forms, err := ragel.CompileASCIIClassifier([]string{"alpha", "[a-z]+", "a[ ]+b"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	p := plans.RequestHead()
	plan, err := p.CompileColumns(ragel.PropertySelection{Role: plans.HeaderHost, Form: forms, Prefix: forms})
	if err != nil {
		t.Fatal(err)
	}
	const base = 61
	const prefix = "HoSt:\t  "
	var cols ragel.PropertyColumns
	cols.Reset(plan)
	var r ragel.PropertyReader
	if r.Reset(plans.ResponseHead().Properties(), base, -1, &cols) == nil {
		t.Fatal("response accepted request columns")
	}
	for _, tc := range []struct {
		value        string
		form, prefix uint64
	}{
		{"alpha", 3, 3}, {"a    b", 4, 4}, {"alpha\tX", 0, 3},
	} {
		data := []byte(prefix + tc.value + " \t\r\n")
		for cut := 0; cut < len(data); cut++ {
			if err := r.Reset(p.Properties(), base, -1, &cols); err != nil {
				t.Fatal(err)
			}
			var e ragel.PropertyEvent
			var f ragel.PropertyFacts
			part := append([]byte(nil), data[:cut]...)
			n, ok, err := r.Next(part, false, &e, &f)
			clear(part)
			if _, ready := cols.Result(); ready || n != cut || ok || err != nil {
				t.Fatalf("cut %d: premature column, used %d, err %v", cut, n, err)
			}
			n, ok, err = r.Next(data[cut:], false, &e, &f)
			out, ready := cols.Result()
			if n != len(data)-cut || !ok || !ready || err != nil || out.Status != 0 || out.Role != plans.HeaderHost ||
				out.Start != base+len(prefix) || out.End != base+len(prefix)+len(tc.value) || out.Last != tc.value[len(tc.value)-1] || out.Forms != tc.form || out.Prefix != tc.prefix {
				t.Fatalf("cut %d, %q: result %+v, err %v", cut, tc.value, out, err)
			}
			if _, ok, err := r.Next([]byte("Other: alpha\r\n"), false, &e, &f); err != nil || !ok {
				t.Fatal("missing adjacent field", err)
			}
			if _, ready := cols.Result(); ready {
				t.Fatal("column leaked to unselected role")
			}
		}
	}
}

func TestLegacyTransferFacts(t *testing.T) {
	const start = "POST / HTTP/1.1\r\n"
	for _, tc := range []struct {
		value                       string
		contains, chunked, identity bool
		double, trailing, control   bool
	}{
		{" Chunked", true, true, false, false, false, false},
		{"  identITY ", false, false, true, true, true, false},
		{" \tchunked, a\r b", true, false, false, false, false, true},
	} {
		raw := []byte(start + "Transfer-Encoding:" + tc.value + "\r\n\r\n")
		var h plans.Head
		var row plans.StartLine
		var e ragel.PropertyLine
		var f plans.Control
		_, rest := h.SplitStart(plans.RequestHead(), raw, &row)
		_, tail, _ := h.SplitHeader(rest, nil, false, &e, &f)
		if e.Role != plans.HeaderTransferEncoding || string(tail) != "\r\n" || f.ContainsChunked != tc.contains || f.Chunked != tc.chunked || f.Identity != tc.identity ||
			f.DoubleSpace != tc.double || f.TrailingSpace != tc.trailing || f.ControlByte != tc.control ||
			h.Transfers != 1 || h.Chunked != tc.chunked || h.ContainsChunked != tc.contains || h.Identity != tc.identity {
			t.Errorf("%q: contains %t, chunked %t, identity %t, double %t, trailing %t, control %t", tc.value, f.ContainsChunked, f.Chunked, f.Identity, f.DoubleSpace, f.TrailingSpace, f.ControlByte)
		}
	}
}

func TestLegacyMediaSpellingCuts(t *testing.T) {
	const prefix = "Content-type:\t"
	for _, text := range []string{"APPLICATION/JSON", "text/plain;z=" + strings.Repeat("UPdown ", 18) + "End"} {
		dst := make([]byte, len(text))
		legacyPropertyCuts(t, plans.RequestHead(), prefix+text+" \t\r\n", -1, func(e ragel.PropertyEvent, f ragel.PropertyFacts) {
			clear(dst)
			if e.Role != plans.HeaderContentType || f.Media.Start != e.Start+len(prefix) || f.Media.End != e.ValueEnd ||
				f.Media.End-f.Media.Start != len(text) || !f.Media.Upper || !f.CopyMedia(dst, []byte(text)) || string(dst) != strings.ToLower(text) {
				t.Fatalf("media spelling length %d: range [%d,%d), upper %v", len(text), f.Media.Start, f.Media.End, f.Media.Upper)
			}
		})
	}
}

func TestLegacySetCookieScope(t *testing.T) {
	const msg = "HTTP/1.1 204 Done\r\nSet-Cookie: a=b; Path=/; Secure; SECURE\r\nSet-Cookie: mode=clean; Secure\r\nOther: mode=clean; Secure\r\n\r\n"
	var h plans.Head
	var start plans.StartLine
	var line ragel.PropertyLine
	var f plans.Control
	var scratch [32]byte
	data := []byte(msg)
	check := func() {
		_, tail := h.SplitStart(plans.ResponseHead(), data, &start)
		for i, want := range [...]ragel.ParameterFacts{{Attributes: 3, Duplicates: 1}, {Attributes: 1}, {}} {
			_, tail, _ = h.SplitHeader(tail, scratch[:], false, &line, &f)
			if (line.Role == plans.HeaderSetCookie) != (i < 2) || f.Parameters != want {
				t.Fatalf("field %d: role %d, counters %+v, want %+v", i, line.Role, f.Parameters, want)
			}
		}
		if string(tail) != "\r\n" {
			t.Fatalf("unexpected remainder %q", tail)
		}
	}
	if n := testing.AllocsPerRun(32, check); n != 0 {
		t.Errorf("Set-Cookie headers allocated %g times", n)
	}
}
