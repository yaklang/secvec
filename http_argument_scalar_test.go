//go:build minirehs_regions

package secvec

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

func scalarRequests(s string) [][]byte {
	q := "v=" + url.QueryEscape(s)
	body, _ := json.Marshal(map[string]string{"v": s})
	return [][]byte{
		[]byte("GET /?" + q + " HTTP/1.1\r\n\r\n"),
		bulkRequest("application/x-www-form-urlencoded", q),
		bulkRequest("application/json", string(body)),
		bulkRequest("multipart/form-data; boundary=ExampleX", string(formBody(formPart("v", "", []byte(s))))),
		[]byte("GET / HTTP/1.1\r\nX-Label: " + s + "\r\n\r\n"),
		[]byte("GET / HTTP/1.1\r\nCookie: v=" + strings.ReplaceAll(url.QueryEscape(s), "+", "%20") + "\r\n\r\n"),
	}
}

func TestScalarProofStorage(t *testing.T) {
	samples := [][]byte{[]byte(`<base href=\"https://example.invalid/\">`), []byte(`panel.innerHTML = location.\u0068ash`), []byte(`sh -c \"pwd\"`)}
	// Consume the escape declaration's emitted mask together with its
	// spelling. The strict interpretation is checked on the same commit.
	read := func(raw []byte) scalarProof {
		var scratch [maxProofBytes]byte
		var mask [4]uint64
		data, tags, valid := jsonFieldPlan.Decode(scratch[:0], raw, &mask)
		view, ok := jsonFieldResult(data, tags, valid, false)
		if !ok || len(view) >= len(raw) {
			t.Fatalf("missing JSON spelling for %q", raw)
		}
		folded := requestScalarMask(mask)
		arg := requestArgument{raw: raw}
		proof, derived := arg.eval(nil, view, len(view) < len(raw), &folded, nil)
		if proof.family != "" && !derived {
			t.Fatalf("JSON evidence lost its source for %q", raw)
		}
		return proof
	}
	for _, raw := range samples {
		if got := read(raw); got.family == "" {
			t.Fatalf("missing evidence for %q", raw)
		}
	}
	var scratch [maxProofBytes]byte
	data, tags, valid := jsonFieldPlan.Decode(scratch[:0], samples[1], nil)
	if _, ok := jsonFieldResult(data, tags, valid, true); ok {
		t.Fatal("ambiguous escaped name trusted by a benign proof")
	}
	if n := testing.AllocsPerRun(100, func() {
		for _, raw := range samples {
			read(raw)
		}
	}); n != 0 {
		t.Fatalf("per-field heap allocation: %g", n)
	}
}

func TestIsolatedBrowserPair(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range []string{"%3Cbase%20href=%22https%3A%2F%2Fcdn.example.invalid%2F%22%3E", "%3Fcallback=window.name"} {
		for _, raw := range [][]byte{bulkRequest("application/x-www-form-urlencoded", pair), []byte("GET /?" + pair + " HTTP/1.1\r\n\r\n")} {
			r, err := d.DetectInto(raw, cfg, nil, w)
			if err != nil || !r.Alert || r.Evidence.Kind != HTTPBehaviorActiveMarkup || r.Evidence.Track != ragel.TrackDecoded {
				t.Errorf("pair %q alert=%v evidence=%+v err=%v", pair, r.Alert, r.Evidence, err)
			}
		}
	}
	actions, err := standaloneActions()
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []struct {
		kind       ragel.FlowKind
		components ragel.FormComponents
	}{{plans.FlowQuery, plans.Query()}, {plans.FlowForm, plans.FormData()}} {
		plan, err := plans.Assignment(source.kind, actions.plan)
		if err != nil {
			t.Fatal(err)
		}
		var reader ragel.FormReader
		var join ragel.FormJoin
		for _, s := range []string{"link.href=location.hash", "panel.innerHTML=location.hash", "field=<base href='https://example.invalid'>"} {
			if err := reader.Reset(formFields, 0, source.components, nil); err != nil {
				t.Fatal(err)
			}
			if err := reader.Join(plan, &join); err != nil {
				t.Fatal(err)
			}
			var ev ragel.FormEvent
			n, committed, err := reader.Next([]byte(s), true, &ev)
			if err != nil || !committed || n != len(s) || ev.Status != 0 || ev.Equal != strings.IndexByte(s, '=') ||
				ev.Key.RawStart != 0 || ev.Key.RawEnd != ev.Equal || ev.Value.RawStart != ev.Equal+1 || ev.Value.RawEnd != len(s) {
				t.Fatalf("source %d malformed field ranges for %q: %d %v %v", source.kind, s, n, committed, err)
			}
			if _, joined := join.Output(); joined {
				t.Errorf("source %d joined name and value %q", source.kind, s)
			}
		}
	}
}

func TestSQLWholeTransport(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"item'; SELECT qty FROM ledger --", strings.Repeat("x", 3300) + "' OR 12=13--"} {
		for i, b := range scalarRequests(s) {
			r, err := d.DetectInto(b, cfg, nil, w)
			if err != nil || !r.Alert {
				t.Errorf("mode %d len %d evidence=%+v err=%v", i, len(s), r.Evidence, err)
			}
		}
	}
	// Every fixture declares its transport depth. A missing or malformed
	// JSON spelling cannot lend a partial prefix to the relation proof.
	for _, tc := range []struct {
		wire              string
		hex, invalid, sql bool
	}{
		{"12\\tand\\t7=8", false, false, true},
		{"-35\\tor\\t45<>47", false, false, true},
		{"12 \\\\x61nd 3=4", true, false, true},
		{"12\\tand\\t7=", false, false, false},
		{"report\\t12 and 7=8", false, false, false},
		{"SELECT \\\\x63\\\\x61\\\\x74 FROM inventory", true, false, false},
		{"12\\tand\\t7=8\\u", false, true, false},
	} {
		var first, second [maxProofBytes]byte
		var mask [4]uint64
		data, tags, valid := jsonFieldPlan.Decode(first[:0], []byte(tc.wire), &mask)
		view, ok := jsonFieldResult(data, tags, valid, false)
		if ok == tc.invalid {
			t.Fatalf("JSON complete=%t for %q", ok, tc.wire)
		}
		if tc.hex {
			mask = [4]uint64{}
			view, _, ok = requestHexPlan.Decode(second[:0], view, &mask)
			if !ok || len(view) >= len(data) {
				t.Fatalf("missing embedded spelling %q", tc.wire)
			}
		}
		folded := requestScalarMask(mask)
		got := decodedScalarOperationMasked(view, &folded)
		// The public spelling goes through the complete JSON observation
		// too. Supplying a prepared view above cannot mask a lost trigger.
		const start = 19
		record := recordJSONValue([]byte(tc.wire), start)
		if tc.sql && (record.family != ClassSQLi || !record.decoded || record.start != start || record.end != start+len(tc.wire)) ||
			!tc.sql && record.family != "" {
			t.Errorf("record spelling %q got %+v", tc.wire, record)
		}
		if tc.sql && got.family != ClassSQLi {
			t.Errorf("no complete relation %q: %+v", tc.wire, got)
		}
		if !tc.sql && got.family != "" {
			t.Errorf("unbound relation %q: %+v", tc.wire, got)
		}
	}
}
