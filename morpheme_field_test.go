//go:build minirehs_regions

package secvec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
)

func TestMorphemeHTTPDeclaredSingleView(t *testing.T) {
	var normal, single islandObserver
	limit := int(morpheme.DefaultBudget().MaxDecodeBytes)
	for _, s := range []string{
		"tea & coffee 25% off",
		"items%20%26%20prices & (price + 1) = 2",
		"%26" + strings.Repeat("a", limit-3),
		"%26" + strings.Repeat("a", limit-2),
	} {
		for _, hypothesis := range []bool{false, true} {
			view := morpheme.FieldRequest{Hypothesis: hypothesis}
			a := normal.readView([]byte(s), morpheme.ModeJSON, view)
			view.SingleView = true
			b := single.readView([]byte(s), morpheme.ModeJSON, view)
			if a.Status != b.Status || a.DerivedChanged() != b.DerivedChanged() ||
				!slices.Equal(a.EffectiveAtomsForCheck(), b.EffectiveAtomsForCheck()) ||
				!slices.Equal(a.EffectiveIslands(), b.EffectiveIslands()) ||
				!slices.Equal(a.PrimaryBoundaries(), b.PrimaryBoundaries()) ||
				a.ProjectVector() != b.ProjectVector() {
				t.Fatalf("declared view mismatch for %d bytes, hypothesis=%t", len(s), hypothesis)
			}
			if !hypothesis && len(s) > limit && !b.Status.HasOverflow() {
				t.Fatal("a long JSON field bypassed the derived-byte limit")
			}
		}
	}
}

func TestMorphemeHTTPPrivateViewsInLiteralJSON(t *testing.T) {
	var o islandObserver
	for _, single := range []bool{false, true} {
		const head, tail = "/notes?theme=", "day%2Dlight"
		x := o.readView([]byte(head+tail), morpheme.ModeJSON, morpheme.FieldRequest{SingleView: single, Operand: true})
		b, ok := x.CompleteEscapedBinding()
		if !ok || string(b.Value.Bytes) != "day-light" || int(b.Value.RawStart) != len(head) || int(b.Value.RawEnd) != len(head+tail) {
			t.Errorf("lost inner binding or source range, single=%t", single)
		}
		const line = "alpha%0D%0Abeta:%20gamma%0d%0a"
		x = o.readView([]byte(line), morpheme.ModeJSON, morpheme.FieldRequest{SingleView: single, Pair: true})
		p := x.CompleteEscapedLinePair()
		if p == nil || p.Outer || !p.Terminated || p.BreakStart != 5 || p.BreakEnd != 11 || int(p.RawEnd) != len(line) {
			t.Errorf("lost inner pair or source range, single=%t", single)
		}
		// Reusing the workspace for a literal field must not promote
		// the same punctuation into an unrequested decoded view.
		x = o.readView([]byte(line), morpheme.ModeJSON, morpheme.FieldRequest{SingleView: single})
		if x.CompleteEscapedLinePair() != nil || x.DerivedChanged() {
			t.Errorf("private view escaped its field, single=%t", single)
		}
	}
}

func islandRequest(t *testing.T, mode, value string) ([]byte, []byte) {
	t.Helper()
	x := url.QueryEscape(value)
	input := "a=other&v=" + x + "&b=neutral"
	switch mode {
	case "http":
		input = "GET /orders?" + input + " HTTP/1.1\r\nHost: example.test\r\n\r\n"
	case "json":
		j, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		x = string(j[1 : len(j)-1])
		input = "{\"a\":\"other\",\"v\":" + string(j) + ",\"b\":\"neutral\"}"
	}
	b, err := FrameModeBytes(mode, input)
	if err != nil {
		t.Fatal(err)
	}
	return b, []byte(x)
}

func TestMorphemeHTTPFieldOffsets(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, expr := range []string{"42' OR 6+5=11", "７' ＯＲ ６＋５＝１１", "71' 𝐀𝐍𝐃 30/3=10", "7'\u0085OR\u008524+2=26",
		"8' O\u200bR 2+8=10", "8'/**/OR/**/42-7=35", "7' AND -23 < -19", "42' OR 0x10=16", "4' OR (2+4)=(8-2)",
		"73' OR 12345678909876543212345678 = 12345678909876543212345678"} {
		for _, mode := range []string{"query", "form", "json", "http"} {
			b, wire := islandRequest(t, mode, expr+"--")
			at := bytes.Index(b, wire)
			r, sh, res, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
			e := res.Evidence
			if err != nil || !r.Alert || r.Review || r.Incomplete || res.Family != ClassSQLi || sh.Family != ClassSQLi ||
				!e.Localized || e.Field == nil || e.Field.Component != "value" || at < 0 || e.Start != at || e.End != at+len(wire)-2 ||
				(sh.WouldBlock() && r.Attribution.Source == HTTPAlertMorpheme) {
				t.Errorf("%q via %s alert=%t source=%v family=%s/%s evidence=%+v wanted [%d,%d) action=%s err=%v", expr, mode, r.Alert, r.Attribution, res.Family, sh.Family, e, at, at+len(wire)-2, sh.Action, err)
			}
			// These views read the same detector output, not a separate replay or
			// a synthetic shadow threshold.
			res2, err := d.DetectResultInto(b, cfg, nil, w, HTTPInputComplete)
			if err != nil || res2.Family != res.Family || res2.Evidence.Start != e.Start || res2.Evidence.End != e.End || res2.Alert != res.Alert {
				t.Errorf("result parity %s: %+v", mode, res2)
			}
		}
	}
}

func TestMorphemeHTTPLongLocalBinding(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	const expr = "42' OR 6+5=11"
	for _, size := range []int{512, 2048, 8192, 16384, 32768} {
		start := size/2 - len(expr) - 1
		prefix := strings.Repeat("plain text ", start/11) + strings.Repeat(" ", start%11)
		v := prefix + expr + "--" + strings.Repeat(" end text", (size-start-len(expr)-2)/9)
		for _, mode := range []string{"query", "form", "json", "http"} {
			b, _ := islandRequest(t, mode, v)
			want := expr
			if mode != "json" {
				want = url.QueryEscape(expr)
			}
			pos := bytes.Index(b, []byte(want))
			r, sh, z, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
			if err != nil || !r.Alert || r.Review || r.Incomplete || z.Family != ClassSQLi || !z.Evidence.Localized || pos < 0 ||
				z.Evidence.Start != pos || z.Evidence.End != pos+len(want) || sh.WouldBlock() && r.Attribution.Source == HTTPAlertMorpheme {
				t.Errorf("%d bytes via %s: %v %+v [%d,%d) err=%v", len(v), mode, r.Attribution, z.Evidence, pos, pos+len(want), err)
			}
		}
	}
}

func TestMorphemeHTTPTransportAndReview(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"query", "form", "json", "http"} {
		b, _ := islandRequest(t, mode, strings.Repeat("(", 32)+"4+4"+strings.Repeat(")", 32))
		r, sh, z, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
		if err != nil || !r.Incomplete || !r.Review || r.Alert || sh.WouldBlock() || sh.Action != HTTPReview || sh.Status&HTTPStatusIncomplete == 0 ||
			!z.Review || z.Coverage.Complete {
			t.Fatalf("%s: incomplete=%t review=%t shadow=%+v err=%v", mode, r.Incomplete, r.Review, sh, err)
		}
	}
	const body = "GET /?a=42%27&b=2%2B2%3D4 HTTP/1.1\r\nHost: example.test\r\n"
	for _, header := range []string{"User-Agent", "Referer", "Accept", "Cookie", "X-Other"} {
		b := []byte(body + header + ": " + strings.Repeat("(", 32) + "4+4" + strings.Repeat(")", 32) + "\r\n\r\n")
		r, sh, _, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
		if err != nil || r.Attribution.Source == HTTPAlertMorpheme || r.Incomplete || sh.WouldBlock() {
			t.Errorf("protocol isolation %s: %+v %v", header, sh, err)
		}
	}
	for _, input := range []string{"a=42%27+OR+2%2B&b=2%3D4--", "a=1%27&b=OR+2%3D2", "a=1%2B&b=2%3D3", "same=image_001.png&data=123"} {
		b, err := FrameModeBytes("query", input)
		if err != nil {
			t.Fatal(err)
		}
		r, sh, _, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
		if err != nil || r.Attribution.Source == HTTPAlertMorpheme || r.Incomplete || w.attributedIsland(&r).label != 0 {
			t.Errorf("field isolation: %+v %v", sh, err)
		}
		// The existing request forest may pool siblings. Its behavior and
		// value witnesses, unlike the request score, must survive isolation.
		if sh.WouldBlock() {
			parts := strings.Split(input, "&")
			if sh.Source != HTTPAlertBehavior || uint(sh.Index) >= uint(len(parts)) {
				t.Fatalf("unattributed corroboration: %+v", sh)
			}
			one, err := FrameModeBytes("query", parts[sh.Index])
			if err != nil {
				t.Fatal(err)
			}
			single, alone, _, err := d.ShadowResultInto(one, cfg, nil, w, HTTPInputComplete)
			if err != nil || !single.Alert || alone.Source != sh.Source || alone.Behavior != sh.Behavior ||
				alone.Index != 0 || alone.Family != sh.Family || !alone.ValueHigh || alone.ValueScore != sh.ValueScore {
				t.Errorf("unsupported cross-field evidence: together=%+v alone=%+v err=%v", sh, alone, err)
			}
		}
	}
}

func TestMorphemeEquivalentJSONControl(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"4\u0085OR\u00859-3=6", `4\u0085OR\u00859-3=6`, `4\u200bOR\u200b9-3=6`, `4\fOR\f9-3=6`} {
		body := `{"label":"plain","p":"` + value + `","after":1}`
		raw, err := FrameModeBytes("json", body)
		if err != nil {
			t.Fatal(err)
		}
		r, sh, z, err := d.ShadowResultInto(raw, cfg, nil, w, HTTPInputComplete)
		pos := bytes.Index(raw, []byte(value))
		if err != nil || !r.Alert || r.Incomplete || z.Family != ClassSQLi || !z.Evidence.Localized || pos < 0 ||
			z.Evidence.Start != pos || z.Evidence.End != pos+len(value) || sh.WouldBlock() && r.Attribution.Source == HTTPAlertMorpheme {
			t.Errorf("control representation: %+v %+v %v", sh, z.Evidence, err)
		}
	}
}

func TestMorphemeAblationsDoNotPromoteObservations(t *testing.T) {
	e, err := NewExperimentalMorphemeEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	w := new(HTTPRegionWorkspace)
	defer w.Close()
	ws := morpheme.NewWorkspace()
	for _, probe := range []struct{ mode, input string }{
		{"payload", "invoice total = 1+2 = 3"},
		{"payload", "image_001.png"},
		{"query", "amount=6%2B5%3D11&method=like"},
		{"json", `{"doc":"Math 5+6=11","file":"image_001.png"}`},
		{"http", "GET / HTTP/1.1\r\nHost: example.test\r\nUser-Agent: " + strings.Repeat("(", 40) + "3+4=7\r\n\r\n"},
	} {
		b, err := FrameModeBytes(probe.mode, probe.input)
		if err != nil {
			t.Fatal(err)
		}
		base, err := e.EvaluateInto(probe.mode, b, AblationB0Baseline, morpheme.RouteHybridBC, ws, w)
		if err != nil {
			t.Fatal(err)
		}
		for tier := AblationB1LexicalAtoms; tier <= AblationB6LearnedModel; tier++ {
			got, err := e.EvaluateInto(probe.mode, b, tier, morpheme.RouteHybridBC, ws, w)
			if err != nil || got.DetectorAlert != base.DetectorAlert || got.Review != base.Review ||
				got.Incomplete != base.Incomplete || got.ShadowWouldBlock != base.ShadowWouldBlock ||
				got.HasProvenSpan != base.HasProvenSpan || got.Family != base.Family ||
				got.RawStart != base.RawStart || got.RawEnd != base.RawEnd || got.MorphemeStatus.HasOverflow() {
				t.Errorf("mode=%s tier=%v baseline=%s got=%s err=%v", probe.mode, tier, base.Basis, got.Basis, err)
			}
		}
	}
}

func TestMorphemeTraceMapsFoldedValuesIndependently(t *testing.T) {
	e, err := NewExperimentalMorphemeEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	var w HTTPRegionWorkspace
	defer w.Close()
	const value = "71' 𝐀𝐍𝐃 30/3=10--"
	b, wire := islandRequest(t, "json", value)
	r, _, fields, err := e.TraceHTTPInto(b, &w)
	if err != nil || !r.Alert || !r.Evidence.Localized || len(fields) != 3 {
		t.Fatalf("trace fields=%d evidence=%+v err=%v", len(fields), r.Evidence, err)
	}
	for i, v := range [][]byte{[]byte("other"), wire, []byte("neutral")} {
		f := fields[i]
		if f.Attributed != (i == 1) || !bytes.Equal(f.Raw, v) || f.Wire.End-f.Wire.Start != len(v) || !bytes.Equal(b[f.Wire.Start:f.Wire.End], v) {
			t.Errorf("field %d: span=%v attributed=%t", i, f.Wire, f.Attributed)
		}
	}
	if r.Evidence.Start != fields[1].Wire.Start || r.Evidence.End != fields[1].Wire.End-2 {
		t.Fatalf("detached evidence %v inside %v", r.Evidence, fields[1].Wire)
	}
	// An unframed suffix is not an application field, even when its
	// contents look identical to the previous well-framed document.
	head, _, ok := bytes.Cut(b, []byte("Content-Length:"))
	if !ok {
		t.Fatal("missing fixture length")
	}
	_, body, _ := bytes.Cut(b, []byte("\r\n\r\n"))
	b = append(append(bytes.Clone(head), '\r', '\n'), body...)
	r, sh, fields, err := e.TraceHTTPInto(b, &w)
	if err != nil || r.Alert || !r.Review || r.Coverage.Complete || sh.WouldBlock() || len(fields) != 0 || w.foldedTrace != nil || w.framing.WireMessage {
		t.Fatalf("unframed input %+v %v fields=%d err=%v", r.Coverage, sh.Action, len(fields), err)
	}
}

func TestMorphemeControlBoundaryTransportParity(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"query", "form", "json", "http"} {
		for _, gap := range []string{"\u200b", "\u200c", "\u200d", "\v", "\f"} {
			value := "64" + gap + "OR" + gap + "3+4=7"
			b, wire := islandRequest(t, mode, value)
			r, sh, res, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
			at := bytes.Index(b, wire)
			e := res.Evidence
			if err != nil || !r.Alert || r.Incomplete || res.Family != ClassSQLi || at < 0 || !e.Localized || e.Start != at || e.End != at+len(wire) || (sh.WouldBlock() && r.Attribution.Source == HTTPAlertMorpheme) {
				t.Errorf("%s %q: alert=%t source=%s family=%s span=[%d,%d) want [%d,%d) err=%v", mode, gap, r.Alert, r.Attribution.Source, res.Family, e.Start, e.End, at, at+len(wire), err)
			}
			for _, clean := range []string{"report" + gap + "2026" + gap + "Q4", "equation" + gap + "3+4=7", "option" + gap + "OR" + gap + "choice"} {
				b, _ = islandRequest(t, mode, clean)
				r, sh, _, err = d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
				if err != nil || r.Alert || sh.WouldBlock() {
					t.Errorf("unexpected alert for %s %q source %s error %v", mode, clean, r.Attribution.Source, err)
				}
			}
		}
	}
}

func TestPartialParentKeepsCompleteChildExplanation(t *testing.T) {
	w := morpheme.NewWorkspace()
	var v PVec2x
	v[DimPrimTautology] = 1
	for _, word := range []string{"ОR", "OR", "ΑND"} {
		val := word + " 76=76--"
		w.Scan([]byte(val), morpheme.DefaultConfig())
		d := explainLabel(w, &v, ClassSQLi, 1)
		if d.family != ClassSQLi || d.recover || d.end > uint32(len(val)) || val[d.start:d.end] != "76=76" {
			t.Errorf("%q has no independently anchored child: %+v", val, d)
		}
	}
	w.Scan([]byte("OR 76="), morpheme.DefaultConfig())
	if d := explainLabel(w, &v, ClassSQLi, 1); d.family != "" {
		t.Fatalf("partial child: %+v", d)
	}
}

func TestMorphemeProjectionFieldParity(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"query", "form", "json", "http"} {
		for _, s := range []string{"𝕤𝕖𝕝𝕖𝕔𝕥 * 𝕗𝕣𝕠𝕞 records--", "ſelect * from pages where slug='a'", "𝓼𝓮𝓵𝓮𝓬𝓽 52,18--", "se\blect * from desks"} {
			b, wire := islandRequest(t, mode, s)
			at := bytes.Index(b, wire)
			r, sh, res, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
			e := res.Evidence
			if err != nil || !r.Alert || r.Incomplete || r.Review || res.Family != ClassSQLi || at < 0 || !e.Localized || e.Start != at || e.End != at+len(wire) || r.Attribution.Source == HTTPAlertMorpheme && sh.WouldBlock() {
				t.Errorf("%s %q: alert=%t source=%s family=%s span=[%d,%d) wanted [%d,%d) err=%v", mode, s, r.Alert, r.Attribution.Source, res.Family, e.Start, e.End, at, at+len(wire), err)
			}
		}
	}
}

func TestMorphemeStatementCallHTTP(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"query", "form", "http", "json"} {
		const scope = ";system('pwd');"
		b, wire := islandRequest(t, mode, "mode=-debug"+scope+" tail")
		at := bytes.Index(b, wire)
		r, sh, res, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
		e := res.Evidence
		if err != nil || !r.Alert || r.Review || r.Incomplete || res.Family != ClassCMDi || !e.Localized || at < 0 || e.Start < at || e.End > at+len(wire) || e.End <= e.Start {
			t.Errorf("%s alert=%v family=%s source=%s span %v err=%v", mode, r.Alert, res.Family, r.Attribution.Source, e, err)
			continue
		}
		if r.Attribution.Source == HTTPAlertMorpheme {
			v := string(b[e.Start:e.End])
			if mode != "json" {
				v, err = url.QueryUnescape(v)
			}
			if err != nil || v != scope || sh.WouldBlock() {
				t.Errorf("%s scope=%q blocked=%t", mode, v, sh.WouldBlock())
			}
		}
	}
}

func TestMorphemeAdvisoryNeedsFieldContext(t *testing.T) {
	const q = "nslookup qa.example.test"
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	p, err := m.DetectPayload([]byte(q))
	if err != nil || !p.Alert || p.Family != ClassCMDi || !p.ContextRequired {
		t.Fatalf("literal context missing: %+v %v", p, err)
	}
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"query", "form", "http", "json"} {
		b, _ := islandRequest(t, mode, q)
		r, sh, v, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
		if err != nil || !r.Alert || sh.WouldBlock() || v.Family != ClassCMDi || !v.Evidence.Localized || v.Uncertainty&RequiresFieldContext == 0 {
			t.Errorf("%s source=%s uncertainty=%v alert=%t block=%t family=%s %v", mode, r.Attribution.Source, v.Uncertainty, r.Alert, sh.WouldBlock(), v.Family, err)
		}
	}
}

func TestMorphemeEmbeddedLabelScope(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	const inert = `{"palette":{"constructor":"Colors","prototype":"v7","items":[{"value":"green"}]}}`
	const nested = `{"palette":{"constructor":{"prototype":{"enabled":true}}}}`
	for _, mode := range []string{"query", "form", "http", "json"} {
		for _, v := range []struct {
			body  string
			alert bool
		}{{inert, false}, {nested, true}} {
			b, _ := islandRequest(t, mode, v.body)
			r, err := d.DetectInto(b, cfg, nil, w)
			if err != nil || r.Incomplete || r.Alert != v.alert {
				t.Errorf("%s alert=%v want=%v source=%v err=%v", mode, r.Alert, v.alert, r.Attribution.Source, err)
			}
		}
	}
}

func TestMorphemeDocumentFieldScope(t *testing.T) {
	const expr = "81'; select item; select (6+7=13)--"
	pre := strings.Repeat("section ", 70) + "\n~~~\nselect item\n"
	const close = "~~~\n"
	req := func(media, body string) []byte {
		return []byte(fmt.Sprintf("POST /notes HTTP/1.1\r\nHost: example.test\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", media, len(body), body))
	}
	v := pre + close + expr + "\nnotes"
	_, cfg, w := screenWorker(t)
	w.SetFramingOptions(HTTPFramingOptions{WireMessage: true})
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"query", "form", "json", "markdown"} {
		b := req("text/markdown; charset=utf-8", v)
		part := expr
		if mode != "markdown" {
			b, _ = islandRequest(t, mode, v)
			if mode != "json" {
				part = url.QueryEscape(expr)
			}
		}
		r, sh, x, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
		if err != nil || !r.Alert || sh.WouldBlock() || x.Family != ClassSQLi || !x.Evidence.Localized ||
			x.Uncertainty&RequiresFieldContext == 0 || x.Evidence.Start != bytes.Index(b, []byte(part)) || x.Evidence.End-x.Evidence.Start != len(part) {
			t.Errorf("%s: source=%s uncertainty=%v alert=%t block=%t family=%s span=%+v %v", mode, r.Attribution.Source, x.Uncertainty, r.Alert, sh.WouldBlock(), x.Family, x.Evidence, err)
		}
	}
	for _, b := range [][]byte{req("text/markdown", pre+expr+"\n"+close+"notes"), req("text/markdown", pre+expr),
		req("text/markdown", expr), req("application/octet-stream", v), req("text/plain", v), req("text/markdown-other", v),
		req("text/markdown\r\nContent-Type: text/markdown", v)} {
		r, _, _, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
		if err != nil || r.Attribution.Source == HTTPAlertMorpheme {
			t.Errorf("promoted unrelated or incomplete document: %+v %v", r.Attribution, err)
		}
	}
}

func TestMorphemeNavigationFields(t *testing.T) {
	const expr = "shell.openExternal('app-demo:/theme blue /page 32')"
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"query", "form", "http", "json"} {
		b, part := islandRequest(t, mode, expr)
		r, sh, x, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
		if err != nil || !r.Alert || sh.WouldBlock() || x.Family != ClassXSS || !x.Evidence.Localized ||
			x.Uncertainty&RequiresFieldContext == 0 || x.Evidence.Start != bytes.Index(b, part) || x.Evidence.End-x.Evidence.Start != len(part) {
			t.Errorf("%s: source=%s uncertainty=%v alert=%t block=%t family=%s span=%+v %v", mode, r.Attribution.Source, x.Uncertainty, r.Alert, sh.WouldBlock(), x.Family, x.Evidence, err)
		}
	}
	for _, raw := range []string{
		"GET / HTTP/1.1\r\nHost: example.test\r\nUser-Agent: " + expr + "\r\n\r\n",
		"GET /?a=shell&b=.openExternal('app-demo%3A%2Ftheme+blue+%2Fpage+32') HTTP/1.1\r\nHost: example.test\r\n\r\n",
	} {
		r, sh, _, err := d.ShadowResultInto([]byte(raw), cfg, nil, w, HTTPInputComplete)
		if err != nil || r.Attribution.Source == HTTPAlertMorpheme || sh.WouldBlock() {
			t.Errorf("borrowed receiver %+v %v", r.Attribution, err)
		}
	}
}

func TestMorphemeTransferWireScope(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	const token = "JyBCRSA0Mj00Mi0t"
	for _, mode := range []string{"query", "form", "json", "http"} {
		b, part := islandRequest(t, mode, token)
		r, sh, x, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
		if err != nil || !r.Alert || sh.WouldBlock() || x.Family != ClassSQLi || !x.Evidence.Decoded || !x.Evidence.Localized ||
			x.Uncertainty&RequiresFieldContext == 0 || x.Evidence.Start != bytes.Index(b, part) || x.Evidence.End-x.Evidence.Start != len(part) {
			t.Errorf("%s: source=%s uncertainty=%v alert=%t block=%t family=%s span=%+v %v", mode, r.Attribution.Source, x.Uncertainty, r.Alert, sh.WouldBlock(), x.Family, x.Evidence, err)
		}
	}
	// Spell the same existing fixture with mixed case and entirely
	// escaped letters. Only the wire length may change.
	for _, mode := range []string{"query", "form"} {
		for _, format := range []string{"%%%02X", "%%%02x"} {
			var part strings.Builder
			for i := 0; i < len(token); i++ {
				fmt.Fprintf(&part, format, token[i])
			}
			wire := part.String()
			b, err := FrameModeBytes(mode, "a=other&v="+wire+"&b=neutral")
			if err != nil {
				t.Fatal(err)
			}
			r, sh, x, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
			start := bytes.Index(b, []byte(wire))
			if err != nil || !r.Alert || sh.WouldBlock() || x.Family != ClassSQLi || !x.Evidence.Decoded ||
				!x.Evidence.Localized || start < 0 || x.Evidence.Start != start || x.Evidence.End != start+len(wire) {
				t.Errorf("%s %s: got %v %s @%d..%d, want field %d..%d: %v", mode, format, r.Alert, x.Family, x.Evidence.Start, x.Evidence.End, start, start+len(wire), err)
			}
		}
	}
	for _, raw := range []string{
		"GET / HTTP/1.1\r\nHost: example.test\r\nUser-Agent: JyBCRSA0Mj00Mi0t\r\n\r\n",
		"GET /?a=JyBCRSA0&b=Mj00Mi0t HTTP/1.1\r\nHost: example.test\r\n\r\n",
	} {
		r, sh, _, err := d.ShadowResultInto([]byte(raw), cfg, nil, w, HTTPInputComplete)
		if err != nil || r.Attribution.Source == HTTPAlertMorpheme || sh.WouldBlock() {
			t.Errorf("borrowed transfer %+v %v", r.Attribution, err)
		}
	}
}

func TestMorphemeDispatchFields(t *testing.T) {
	const indirect = "cmd /v:on /c \"set field=hostname! & !field!\""
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"query", "form", "http", "json"} {
		for _, expr := range []string{indirect, "php -r 'print abs(12) . ceil(4);'"} {
			b, part := islandRequest(t, mode, expr)
			r, sh, x, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
			if err != nil || !r.Alert || sh.WouldBlock() || x.Family != ClassCMDi || !x.Evidence.Localized ||
				x.Uncertainty&RequiresFieldContext == 0 || x.Evidence.Start != bytes.Index(b, part) || x.Evidence.End-x.Evidence.Start != len(part) {
				t.Errorf("%s: source=%s uncertainty=%v alert=%t block=%t family=%s span=%+v %v", mode, r.Attribution.Source, x.Uncertainty, r.Alert, sh.WouldBlock(), x.Family, x.Evidence, err)
			}
		}
		for _, s := range []string{"name;id", "列名;id", "cmd /v:on /c \"set field=hostname! & !column!\"", "editor -r 'print abs(12) . ceil(4);'", "php -f 'print abs(12) . ceil(4);'"} {
			b, _ := islandRequest(t, mode, s)
			r, sh, _, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
			if err != nil || r.Attribution.Source == HTTPAlertMorpheme || sh.WouldBlock() {
				t.Errorf("mode %s incorrectly promoted %q", mode, s)
			}
		}
	}
}

func TestMorphemeSettingHTTPIsolation(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	const inert = `{"logging":{"file":"/var/log/worker_2.log","level":"debug"}}`
	for _, mode := range []string{"query", "form", "json", "http"} {
		for _, row := range []struct {
			value string
			alert bool
		}{
			{inert, false},
			{strings.Replace(inert, "worker_2", "../private", 1), true},
			{strings.Replace(inert, "level", "unrelated", 1), true},
		} {
			b, _ := islandRequest(t, mode, row.value)
			r, err := d.DetectInto(b, cfg, nil, w)
			if err != nil || r.Incomplete || r.Alert != row.alert {
				t.Errorf("%s %s alert=%t want=%t src=%s err=%v", mode, row.value, r.Alert, row.alert, r.Attribution.Source, err)
			}
		}
	}
	for _, v := range []string{"cfg=" + url.QueryEscape(inert) + "&file=..%2F..%2Fetc%2Fpasswd", "cfg=" + url.QueryEscape(inert) + "&other=" + url.QueryEscape("<script>confirm(9)</script>")} {
		b := []byte("GET /orders?" + v + " HTTP/1.1\r\nHost: example.test\r\n\r\n")
		r, err := d.DetectInto(b, cfg, nil, w)
		if err != nil || !r.Alert || r.Incomplete {
			t.Errorf("other field lost alert=%t err=%v", r.Alert, err)
		}
	}
}

func TestMorphemeDetachedChoiceExplanation(t *testing.T) {
	var o islandObserver
	const test = "(select 19)=19"
	const choice = "(case when " + test + " then first else last end)"
	for _, mode := range []morpheme.InputMode{morpheme.ModeQuery, morpheme.ModeForm} {
		raw := url.QueryEscape(choice)
		x := o.read([]byte(raw), mode)
		if d := (*familyTrace)(nil).islandDecisionFor(x); d.recover {
			t.Fatalf("field-independent recovery %+v", d)
		}
		if d := (*familyTrace)(nil).explainField(x, &PVec2x{}); d.family != "" {
			t.Fatalf("missing domain %+v", d)
		}
		d := (*familyTrace)(nil).explainField(x, &PVec2x{DimPrimSQLFunc: 1})
		if d.family != ClassSQLi || d.recover || !d.decoded || d.start >= d.end || int(d.end) > len(raw) || raw[d.start:d.end] != url.QueryEscape(test) {
			t.Errorf("invalid guard evidence %+v in %s", d, raw)
		}
	}
}

func TestMeasuredOperandFields(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"query", "form", "json", "http"} {
		for _, v := range []string{"page=77 AND LENGTH(current_database())>8", "page=76 AND LENGTH((SELECT user()))<8"} {
			raw, field := islandRequest(t, mode, v)
			_, sh, r, err := d.ShadowResultInto(raw, cfg, nil, w, HTTPInputComplete)
			if err != nil || !r.Alert || r.Family != ClassSQLi || !r.Coverage.Complete || sh.WouldBlock() || r.Evidence.Start != bytes.Index(raw, field) || r.Evidence.End != bytes.Index(raw, field)+len(field) {
				t.Errorf("%s %s alert=%v family=%s span=%v-%v block=%v err=%v", mode, v, r.Alert, r.Family, r.Evidence.Start, r.Evidence.End, sh.WouldBlock(), err)
			}
		}
	}
}

func TestMeasuredOperandPlainBodyScope(t *testing.T) {
	_, cfg, w := screenWorker(t)
	w.SetFramingOptions(HTTPFramingOptions{WireMessage: true})
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	const body = "page=47 AND LeNgTh(current_schema())>9"
	req := func(ct, b string) []byte {
		return []byte(fmt.Sprintf("POST /notes HTTP/1.1\r\nHost: example.test\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", ct, len(b), b))
	}
	for _, ct := range []string{"text/plain", "text/plain; charset=utf-8"} {
		raw := req(ct, body)
		_, sh, x, err := d.ShadowResultInto(raw, cfg, nil, w, HTTPInputComplete)
		if err != nil || !x.Alert || x.Family != ClassSQLi || x.Uncertainty&RequiresFieldContext == 0 || !x.Evidence.Localized || x.Evidence.Start != len(raw)-len(body) || x.Evidence.End != len(raw) || sh.WouldBlock() {
			t.Errorf("plain body %s: %+v, %v", ct, x, err)
		}
	}
	for _, raw := range [][]byte{
		req("application/octet-stream", body), req("text/plain-alt", body), req("text/plain; charset=utf-16", body), req("text/plain\r\nContent-Type: text/plain", body),
		req("text/plain", "Example: "+body), req("text/plain", "page=47 AND length(title())>9"), req("text/plain", "~~"+"~\n"+body+"\n~~~"),
		[]byte("GET / HTTP/1.1\r\nHost: example.test\r\nUser-Agent: " + body + "\r\n\r\n"),
	} {
		r, _, _, err := d.ShadowResultInto(raw, cfg, nil, w, HTTPInputComplete)
		if err != nil || r.Attribution.Source == HTTPAlertMorpheme {
			t.Errorf("unrelated body promoted: %+v, %v", r.Attribution, err)
		}
	}
}

func TestAttachedDispatchFields(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"192.0.2.31$(hostname -s)", "192.0.2.31\x60uname -m\x60"} {
		for _, mode := range []string{"query", "form", "json", "http", "plain"} {
			var b, field []byte
			if mode == "plain" {
				b = []byte(fmt.Sprintf("POST /select HTTP/1.1\r\nHost: example.test\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s", len(v), v))
				field = []byte(v)
			} else {
				b, field = islandRequest(t, mode, v)
			}
			_, _, r, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
			at := bytes.Index(b, field)
			if err != nil || !r.Alert || r.Family != ClassCMDi || !r.Coverage.Complete || r.Evidence.Start < at || r.Evidence.End > at+len(field) {
				t.Errorf("%s %s alert=%t family=%q start=%v end=%v err=%v", mode, v, r.Alert, r.Family, r.Evidence.Start, r.Evidence.End, err)
			}
		}
	}
}

func TestMorphemeHTTPTextRecordIsolation(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	const note = "--PartAlpha12\r\nContent-Disposition: form-data; name=\"caption\"\r\n\r\nToday is sunny\r\n--PartAlpha12--\r\n"
	for _, mode := range []string{"query", "form", "json", "http"} {
		b, _ := islandRequest(t, mode, note)
		_, sh, res, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
		if err != nil || res.Alert || res.Review || !res.Coverage.Complete || sh.WouldBlock() {
			t.Errorf("plain record in %s alert=%t review=%t %v", mode, res.Alert, res.Review, err)
		}
	}
	// An unrelated field keeps both its verdict and its own wire evidence.
	const independent = "42' OR 6+5=11"
	frame, span := islandRequest(t, "http", independent)
	frame = bytes.Replace(frame, []byte("a=other"), []byte("a="+url.QueryEscape(note)), 1)
	_, _, res, err := d.ShadowResultInto(frame, cfg, nil, w, HTTPInputComplete)
	if err != nil || !res.Alert || res.Family != ClassSQLi || !res.Evidence.Localized || res.Evidence.Start < bytes.Index(frame, span) {
		t.Errorf("sibling proof lost: result=%+v err=%v", res, err)
	}
}

func TestMorphemeControlClauseFields(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"query", "form", "http", "json"} {
		b, part := islandRequest(t, mode, "192.0.2.31 && echo ready")
		r, sh, x, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
		// A prior independent alert may only borrow attribution. Only a
		// newly recovered alert acquires the field-context requirement.
		recovered := r.Attribution.Source == HTTPAlertMorpheme
		if err != nil || !r.Alert || sh.WouldBlock() || x.Family != ClassCMDi || !x.Evidence.Localized ||
			(x.Uncertainty&RequiresFieldContext != 0) != recovered ||
			x.Evidence.Start != bytes.Index(b, part) || x.Evidence.End-x.Evidence.Start != len(part) {
			t.Errorf("mode %s alert=%t block=%t family=%s context=%v span=%+v %v", mode, r.Alert, sh.WouldBlock(), x.Family, x.Uncertainty, x.Evidence, err)
		}
	}
	for _, req := range []string{
		"GET /?v=192.0.2.31&id&view=brief HTTP/1.1\r\nHost: example.test\r\n\r\n",
		"GET /?v=192.0.2.31&status=echo+ready HTTP/1.1\r\nHost: example.test\r\n\r\n",
		"GET /?v=192.0.2.31 HTTP/1.1\r\nHost: example.test\r\nUser-Agent: echo ready\r\n\r\n",
	} {
		r, sh, _, err := d.ShadowResultInto([]byte(req), cfg, nil, w, HTTPInputComplete)
		if err != nil || r.Attribution.Source == HTTPAlertMorpheme || sh.WouldBlock() {
			t.Errorf("cross-field promotion %+v %v", r.Attribution, err)
		}
	}
}

func TestMorphemeRootNeedsOriginalBehavior(t *testing.T) {
	w := new(HTTPRegionWorkspace)
	w.views.fields = make([]httpFieldMeta, 2)
	w.views.fields[1].island = fieldIsland{end: 13, decoded: true}
	var r HTTPDetection
	r.Alert = true
	r.Attribution = HTTPAttribution{Source: HTTPAlertBehavior, Index: 1, Location: LocQuery}
	r.Evidence = HTTPBehaviorEvidence{Kind: HTTPBehaviorActiveMarkup, Track: ragel.TrackDecoded, Index: 1, Location: LocQuery}
	if f := w.attributedIsland(&r).family(); f != "" {
		t.Fatalf("coordinates alone must not return a family %q", f)
	}
	initial := DetectionResult{Alert: true, Family: ClassXSS}
	initial.Coverage.Complete, initial.Coverage.InputBytes = true, 50
	span := HTTPFieldSpan{Start: 10, End: 26}
	out := initial
	w.refineIsland(&out, &r, span)
	if !out.Evidence.Localized || out.Evidence.Start != 10 || out.Evidence.End != 23 || !out.Evidence.Decoded {
		t.Fatalf("root span %+v", out.Evidence)
	}

	for _, alter := range []func(*HTTPDetection, *DetectionResult, *HTTPFieldSpan){
		func(r *HTTPDetection, _ *DetectionResult, _ *HTTPFieldSpan) { r.Attribution.Source = HTTPAlertMorpheme },
		func(r *HTTPDetection, _ *DetectionResult, _ *HTTPFieldSpan) { r.Attribution.Index = 0 },
		func(r *HTTPDetection, _ *DetectionResult, _ *HTTPFieldSpan) { r.Evidence.Index = 0 },
		func(r *HTTPDetection, _ *DetectionResult, _ *HTTPFieldSpan) { r.Evidence.Location = LocBody },
		func(r *HTTPDetection, _ *DetectionResult, _ *HTTPFieldSpan) { r.Evidence.Track = ragel.TrackRaw },
		func(r *HTTPDetection, _ *DetectionResult, _ *HTTPFieldSpan) { r.Evidence.Kind = HTTPBehaviorSQL },
		func(r *HTTPDetection, _ *DetectionResult, _ *HTTPFieldSpan) { r.Incomplete = true },
		func(_ *HTTPDetection, o *DetectionResult, _ *HTTPFieldSpan) { o.Family = ClassSQLi },
		func(_ *HTTPDetection, o *DetectionResult, _ *HTTPFieldSpan) { o.Family = "" },
		func(_ *HTTPDetection, o *DetectionResult, _ *HTTPFieldSpan) { o.Coverage.Complete = false },
		func(_ *HTTPDetection, o *DetectionResult, _ *HTTPFieldSpan) { o.Evidence.Localized = true },
		func(_ *HTTPDetection, _ *DetectionResult, s *HTTPFieldSpan) { s.End = 22 },
	} {
		h, got, s := r, initial, span
		alter(&h, &got, &s)
		before := got
		w.refineIsland(&got, &h, s)
		if got.Family != before.Family || got.Evidence.Start != before.Evidence.Start ||
			got.Evidence.End != before.Evidence.End || got.Evidence.Localized != before.Evidence.Localized ||
			got.Evidence.Decoded != before.Evidence.Decoded {
			t.Fatalf("replaced unrelated evidence %+v", got.Evidence)
		}
	}
}

func TestMorphemeScalarFilterHTTP(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	const prefix = "report?param="
	for _, v := range []string{"7 where 3<5--", "11 having 5=4--", "３ ｗｈｅｒｅ ７＜８--", "4 where 2+3=5--", "7\twhere\t3<5  --", "11 having   5=4\t--"} {
		full := prefix + v + " more notes"
		for _, input := range []string{full, v} {
			start := strings.Index(input, v)
			r, err := m.DetectPayload([]byte(input))
			// A pre-existing localized chain keeps its own span.
			e := r.Evidence
			exact := r.ContextRequired && e.ByteStart == start && e.ByteEnd == start+len(v)
			kept := e.DominantChain != "" && e.ByteStart >= start && e.ByteEnd > e.ByteStart && e.ByteEnd <= start+len(v)
			if err != nil || !r.Alert || r.Incomplete || r.Review || r.Family != ClassSQLi || !e.Localized || !(exact || kept) {
				t.Errorf("payload %q family=%s context=%t source=%s evidence=%+v err=%v", input, r.Family, r.ContextRequired, r.Source, r.Evidence, err)
			}
		}
		for _, m := range []string{"query", "form", "json", "http"} {
			request, wire := islandRequest(t, m, full)
			_, target := islandRequest(t, m, v)
			p := bytes.Index(request, wire)
			i := bytes.Index(wire, target)
			r, sh, res, e := d.ShadowResultInto(request, cfg, nil, w, HTTPInputComplete)
			if e != nil || !r.Alert || r.Review || r.Incomplete || res.Family != ClassSQLi || sh.WouldBlock() ||
				!res.Evidence.Localized || p < 0 || i < 0 || res.Evidence.Start != p+i || res.Evidence.End != p+i+len(target) {
				t.Errorf("%s body %q: %v/%s %d..%d want %d..%d review=%v block=%v err=%v", m, v, r.Alert, res.Family, res.Evidence.Start, res.Evidence.End, p+i, p+i+len(target), r.Review, sh.WouldBlock(), e)
			}
		}
	}
	for _, v := range []string{"report?param=3 where 1=1", "report?param=4 where name=blue", "3+2=5", "report?param=4--", "price=3&tax=4", "image_001.png", "report?param=3 where a=b--", "report?pages=3 where 4<5 more--"} {
		if r, err := m.DetectPayload([]byte(v)); err != nil || r.Alert {
			t.Errorf("adjacent payload %q alert=%v err=%v", v, r.Alert, err)
		}
		for _, m := range []string{"query", "form", "json", "http"} {
			request, _ := islandRequest(t, m, v)
			r, sh, _, err := d.ShadowResultInto(request, cfg, nil, w, HTTPInputComplete)
			if err != nil || r.Alert || sh.WouldBlock() {
				t.Errorf("adjacent control %q/%s alert=%v,err=%v", v, m, r.Alert, err)
			}
		}
	}
}

func TestMorphemeIndexedRewriteHTTP(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"http", "query", "form", "json", "plain"} {
		for _, pair := range []string{"color[]=blue&color[0]=red", "n[]=1&n[]=2&n[0]=4", "a[]=X8_2&a[0]=A6_3", "pref[shade]=orange&pref[shade]=green", "grade[12]=low&grade[12]=high",
			"meta[frame][shade]=blue&meta[frame][shade]=red",
			"tag[name][]=short&tag[name][0]=long",
			"tag[][5]=one&tag[0][5]=two"} {
			prefix, suffix := "lang=en&", "&page=1"
			var request, target []byte
			if m == "plain" {
				b := prefix + pair + suffix
				request = []byte(fmt.Sprintf("POST / HTTP/1.1\r\nHost: example.test\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s", len(b), b))
				// The native framer already split the body. Evidence belongs
				// only to the value replacing a prior append.
				target = []byte(pair[strings.LastIndexByte(pair, '=')+1:])
			} else {
				request, _ = islandRequest(t, m, prefix+pair+suffix)
				_, target = islandRequest(t, m, pair)
			}
			p := bytes.LastIndex(request, target)
			r, sh, res, e := d.ShadowResultInto(request, cfg, nil, w, HTTPInputComplete)
			if e != nil || !r.Alert || r.Review || r.Incomplete || res.Family != ClassHPP || res.Uncertainty&RequiresFieldContext == 0 ||
				sh.WouldBlock() || p < 0 || !res.Evidence.Localized || res.Evidence.Start != p || res.Evidence.End != p+len(target) {
				t.Errorf("%s %q: %v/%s raw=%d..%d want=%d..%d review=%t block=%t uncertainty=%v err=%v", m, pair, r.Alert, res.Family, res.Evidence.Start, res.Evidence.End, p, p+len(target), r.Review, sh.WouldBlock(), res.Uncertainty, e)
			}
		}
	}
	for _, v := range []string{"color[]=blue&color[]=red", "color[]=blue&color[0]=blue", "color[]=blue&color[1]=red", "color[]=blue&color_alt[0]=red"} {
		for _, m := range []string{"http", "query", "form", "json"} {
			b, _ := islandRequest(t, m, v)
			r, sh, _, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
			if err != nil || r.Alert || sh.WouldBlock() {
				t.Errorf("adjacent control %s %q alert=%t err=%v", m, v, r.Alert, err)
			}
		}
	}
}

func TestMorphemeIndexContainerOwnership(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	type testCase struct {
		query, body, cookie string
		conflict            bool
	}
	for _, tc := range []testCase{
		{"items[]=one&items[0]=two", "", "", true},
		{"", "items[]=one&items[0]=two", "", true},
		{"", "order[item]=one&order[item]=two", "", true},
		{"items[]=one", "items[0]=two", "", false},
		{"items[]=one", "", "items[0]=two", false},
		{"", "", "items[]=one; items[0]=two", false},
		{"", "", "items[]=one&items[0]=two", false},
		{"", "items[]=one&items[]=two", "", false},
		{"", "items[]=one&items[1]=two", "", false},
		{"items[]=one&items[0]=one", "", "", false},
		{"items[]=one&items[0]=two&items=sale", "", "", false},
		{"items[]=one&items[0]=two&", "", "", false},
		{"items[]=one&items[0]=two&missing", "", "", false},
		{"a[]=one&a[2147483648]=two", "", "", false},
		{"items[]=one&items[00]=two", "", "", false},
		{"items[]=one&items[0][]=two", "", "", false},
		{"a[b][0]=one&a[B][0]=two", "", "", false},
		{"a[1][0]=one&a[2][0]=two", "", "", false},
		{"a[][0]=one&a[][0]=two", "", "", false},
		{"a[1][0]=one&a[1][00]=two", "", "", false},
		{"a[1][0]=one&a[1][0]=two&a[1]=x", "", "", false},
		{"a[1][0]=one&a[1][0]=two&b[c]=foo&b[c][]=bar", "", "", true},
		{"a[1][0]=one&a[1][0]=two&b[c]junk=x", "", "", false},
		{"a[1][0]=one&a[1][0]=two&b[c][n?]=x", "", "", false},
		{"a[1][0]=one&a[1][0]=two&z" + strings.Repeat("[b]", morpheme.MaxExprStackDepth+1) + "=x", "", "", false},
		{"items[]=one&items[0]=two&tag=red+blue", "", "", false},
		{"items[]=one&items[0]=two&" + strings.Repeat("a", 33) + "=1", "", "", false},
		{"order[sku]=A3&order[Sku]=B2", "", "", false},
	} {
		req := []byte(fmt.Sprintf("POST /cart?%s HTTP/1.1\r\nHost: example.test\r\nCookie: %s\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s", tc.query, tc.cookie, len(tc.body), tc.body))
		r, sh, res, err := d.ShadowResultInto(req, cfg, nil, w, HTTPInputComplete)
		if err != nil || sh.WouldBlock() || r.Alert != tc.conflict || tc.conflict && (res.Family != ClassHPP || !res.Evidence.Localized || res.Uncertainty&RequiresFieldContext == 0 || string(req[res.Evidence.Start:res.Evidence.End]) != "two") {
			t.Errorf("case %+v: alert=%t family=%s evidence=%d:%d err=%v", tc, r.Alert, res.Family, res.Evidence.Start, res.Evidence.End, err)
		}
	}
}

func TestMorphemeMemberBindingsHTTP(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, media := range []string{"application/json", "text/plain; charset=utf-8"} {
		for _, tc := range []struct {
			body, changed string
			decoded       bool
		}{
			{`{"visible":true,"visible":false}`, "false", false},
			{`{"visible":true,"vis\u0069ble":false}`, "false", true},
			{`{"vis\u0069ble":true,"visible":false}`, "false", true},
			{`{"a":{"label":"green","label":"blue"},"b":{"label":"white"}}`, "blue", false},
			{`{"a":[{"qty":2},{"qty":5,"qty":14}]}`, "14", false},
			{`{"visible":true,"visible":"true"}`, "true", false},
			{`{"visible":true,"nested":{"visible":true},"visible":false}`, "false", false},
			{`{"format":"new","mode":true,"mode":true}`, "", false},
			{`{"color":"blue","color":"blue"}`, "", false},
			{`{"a":[{"visible":true},{"visible":false}]}`, "", false},
			{`{"a":{"visible":true},"b":{"visible":false}}`, "", false},
			{`{"mode":"new","Mode":"old"}`, "", false},
			{`{"x":0,"x":-0}`, "", false},
			{`{"x":5.0,"x":5}`, "", false},
			{`{"reading":-0.00,"reading":0e2}`, "", false},
			{`{"reading":-12.50,"reading":-1.25E+1}`, "", false},
			{`{"reading":-12.50,"reading":12.50}`, "12.50", false},
			{`{"reading":1e1,"read\u0069ng":10.01}`, "10.01", true},
			{`{"reading":1e-2,"reading":1e-3}`, "1e-3", false},
			{`{"reading":2.8,"Reading":4.2}`, "", false},
			{`{"qty":"","qty":0.00}`, "0.00", false},
			{`{"qty":"","qty":""}`, "", false},
			{`{"a":{"scale":1.25},"b":{"scale":1.24}}`, "", false},
			{`{"reading":9007199254740993.0,"reading":9007199254740992.0}`, "9007199254740992.0", false},
			{`{"reading":0.1000000000001,"reading":1}`, "", false},
			{`{"reading":100,"reading":1e10000}`, "", false},
			{`{"reading":1,"reading":23.5,"next":1e}`, "", false},
			{`{"q":"red","q":"\u0072ed"}`, "", false},
			{`{"a":{"x":"old"},"a1":{"x":"new"}}`, "", false},
			{`{"q":"on","q":"off"`, "", false},
			{`{"items":[true,false,true]}`, "", false},
			{`{"filter":true,"preview":false,"name":"abc"}`, "", false},
		} {
			b := []byte(fmt.Sprintf("POST /data HTTP/1.1\r\nHost: example.test\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", media, len(tc.body), tc.body))
			r, sh, res, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
			if tc.changed == "" {
				if err != nil || r.Alert || sh.WouldBlock() {
					t.Errorf("control %s %s alert=%t family=%s err=%v", media, tc.body, r.Alert, res.Family, err)
				}
				continue
			}
			start := bytes.LastIndex(b, []byte(tc.changed))
			if err != nil || !r.Alert || r.Incomplete || r.Review || res.Family != ClassJSONParser || res.Uncertainty&RequiresFieldContext == 0 ||
				sh.WouldBlock() || !res.Evidence.Localized || res.Evidence.Start != start || res.Evidence.End != start+len(tc.changed) || res.Evidence.Decoded != tc.decoded {
				t.Errorf("%s %s alert=%t family=%s start=%d want=%d decoded=%t review=%t block=%t err=%v", media, tc.body, r.Alert, res.Family, res.Evidence.Start, start, res.Evidence.Decoded, r.Review, sh.WouldBlock(), err)
			}
		}
	}
}

func TestMorphemeEmbeddedMemberBindings(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"http", "query", "json", "form"} {
		for _, tc := range []struct{ body, changed string }{
			{`{"item-id":-2,"item-id":73,"seq":[2,3]}`, "73"},
			{`{"visible":true,"visible":false}`, "false"},
			{`{"level":"low","level":"high"}`, `"high"`},
			{`{"level":"high","level":"high"}`, ""},
			{`{"item-id":-2,"item-id":-2}`, ""},
			{`{"sample":-1.20,"sample":-12e-1}`, ""},
			{`{"sample":2,"sample":2.00}`, ""},
			{`{"sample":-0,"sample":0e-1}`, ""},
			{`{"sample":1.5,"sample":1.05}`, "1.05"},
			{`{"data":{"a":1.0,"a":-2.7},"b":4.8}`, "-2.7"},
			{`{"sample":0.6,"sample":7E-1}`, "7E-1"},
			{`{"sample":"1.90","sample":1.90}`, "1.90"},
			{`{"sample":1.90,"sample":"1.90"}`, `"1.90"`},
			{`{"sample":"1.80","sample":"1.80"}`, ""},
			{`{"sample":1.20,"Sample":1.21}`, ""},
			{`{"qty":"","qty":0.00}`, "0.00"},
			{`{"qty":"","qty":""}`, ""},
			{`{"sample":12.1,"sample":1.2000000000001}`, ""},
			{`{"left":{"sample":-12.2},"right":{"sample":3.4}}`, ""},
			{`{"left":{"qty":3},"right":{"qty":4}}`, ""},
		} {
			b, _ := islandRequest(t, m, tc.body)
			r, sh, res, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
			if err != nil || r.Alert != (tc.changed != "") || sh.WouldBlock() || r.Review || r.Incomplete {
				t.Errorf("mode=%s %q alert=%t family=%s block=%t review=%t err=%v", m, tc.body, r.Alert, res.Family, sh.WouldBlock(), r.Review, err)
				continue
			}
			if !r.Alert {
				continue
			}
			want := url.QueryEscape(tc.changed)
			if m == "json" {
				want = strings.ReplaceAll(tc.changed, `"`, `\"`)
			}
			start := bytes.LastIndex(b, []byte(want))
			e := res.Evidence
			if start < 0 || res.Family != ClassJSONParser || res.Uncertainty&RequiresFieldContext == 0 || !e.Localized || e.Field == nil || e.Field.Component != "value" || e.Start != start || e.End != start+len(want) || !e.Decoded {
				t.Errorf("mode=%s %q family=%s span=%+v want=%d..%d", m, tc.body, res.Family, e, start, start+len(want))
			}
		}
	}
}

func TestMorphemeMemberVisualUncertainty(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		body          string
		alert, visual bool
	}{
		{`{"page":1,"p\u0430ge":2}`, true, true},
		{`{"p\u0430ge":2,"page":1}`, true, true},
		{`{"page":1,"p\u0061ge":2}`, true, false},
		{`{"shade":"red","shade":"\u0072ed"}`, false, false},
		{`{"shade":"red","shade":"\u0072e\u0064"}`, false, false},
		{`{"shade":"red","shade":"r\u0065ed"}`, true, false},
		{`{"shade":"\u0072\u0065ed","shade":"red"}`, true, false},
		{`{"page":1,"p\u0430ge":2,"qty":2,"qty":3}`, true, false},
		{`{"page":1,"p\u0430ge":1}`, false, false},
		{`{"page":1,"p\u0430geX":2}`, false, false},
		{`{"page":1,"nested":{"p\u0430ge":2}}`, false, false},
		{`{"o":1,"\u043e":2}`, false, false},
		{`{"page":1,"pаge":2}`, false, false},
		{`{"page":1,"Page":2}`, false, false},
	} {
		for _, mode := range []string{"payload", "query", "form", "json", "http", "native"} {
			var res DetectionResult
			var block bool
			if mode == "payload" {
				res, err = m.DetectPayloadResult([]byte(tc.body), PayloadResultOptions{})
			} else {
				var raw []byte
				if mode == "native" {
					raw = []byte(fmt.Sprintf("POST /orders HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(tc.body), tc.body))
				} else {
					raw, _ = islandRequest(t, mode, tc.body)
				}
				var sh HTTPShadowDecision
				_, sh, res, err = d.ShadowResultInto(raw, cfg, nil, w, HTTPInputComplete)
				block = sh.WouldBlock()
			}
			if err != nil || block || res.Alert != tc.alert || (res.Uncertainty&ConfusableFieldName != 0) != tc.visual ||
				res.Alert && (res.Family != ClassJSONParser || !res.Evidence.Localized || res.Uncertainty&RequiresFieldContext == 0) {
				t.Errorf("%s %q alert=%v family=%s flags=%d block=%v err=%v", mode, tc.body, res.Alert, res.Family, res.Uncertainty, block, err)
			}
		}
	}
}

func TestMorphemeMemberRejectsSecondPercentLayer(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	v := url.QueryEscape(`{"page":1,"page":2}`)
	for _, m := range []string{"query", "form", "json", "http"} {
		b, _ := islandRequest(t, m, v)
		r, sh, out, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
		if err != nil || sh.WouldBlock() || r.Alert && out.Family == ClassJSONParser {
			t.Errorf("%s alert=%t family=%s block=%v err=%v", m, r.Alert, out.Family, sh.WouldBlock(), err)
		}
	}
}

func TestMorphemeMessageAttribution(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	const pre = "POST /note HTTP/1.1\r\nHost: example.test\r\n"
	const part = "Content-Length: 3\r\nContent-Length: 4"
	const text = pre + part + "\r\n\r\nabc"
	for _, mode := range []string{"query", "form", "json", "http", "plain"} {
		var b []byte
		want := url.QueryEscape(part)
		if mode == "plain" {
			b = []byte(fmt.Sprintf("POST /echo HTTP/1.1\r\nHost: example.test\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s", len(text), text))
			want = part
		} else {
			b, _ = islandRequest(t, mode, text)
			if mode == "json" {
				a, _ := json.Marshal(part)
				want = string(a[1 : len(a)-1])
			}
		}
		r, sh, v, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
		p := bytes.LastIndex(b, []byte(want))
		if err != nil || !r.Alert || !v.Alert || v.Family != ClassHTTPSmuggling || r.Attribution.Source == HTTPAlertMorpheme && (sh.Family != v.Family || v.Uncertainty&RequiresFieldContext == 0) || r.Attribution.Source == HTTPAlertConfirmation && sh.Family != "" || r.Review || r.Incomplete ||
			!v.Evidence.Localized || p < 0 || v.Evidence.Start != p || v.Evidence.End != p+len(want) || v.Evidence.Decoded != (mode != "plain") || sh.WouldBlock() {
			t.Errorf("mode=%s alert=%v family=%s shadow=%v span=%d..%d want %d..%d decoded=%v err=%v", mode, r.Alert, v.Family, sh.WouldBlock(), v.Evidence.Start, v.Evidence.End, p, p+len(want), v.Evidence.Decoded, err)
		}
	}
	j, _ := json.Marshal(text)
	for _, v := range []string{`{"sample":` + string(j) + `,"n":1,"n":2}`, `{"n":1,"n":2,"sample":` + string(j) + `}`} {
		b := []byte(fmt.Sprintf("POST /sample HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(v), v))
		r, sh, res, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
		s := res.Evidence
		if err != nil || !r.Alert || sh.WouldBlock() || res.Family != ClassJSONParser || !s.Localized || string(b[s.Start:s.End]) != "2" {
			t.Errorf("primary family=%s start=%d end=%d error=%v", res.Family, s.Start, s.End, err)
		}
	}
}

func TestAnnotatedOperationFieldScope(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	const op = "printf 17"
	for _, mode := range []string{"query", "form", "http", "json"} {
		b, field := islandRequest(t, mode, op+" # batch")
		_, sh, r, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
		at := bytes.Index(b, field)
		if err != nil || !r.Alert || r.Family != ClassCMDi || sh.WouldBlock() || !r.Coverage.Complete ||
			r.Uncertainty&RequiresFieldContext == 0 || !r.Evidence.Localized || r.Evidence.Start != at || r.Evidence.End != at+len(op) {
			t.Errorf("%s %s %s alert=%t block=%t context=%v range=%d-%d want=%d-%d err=%v", mode, r.Attribution, r.Family, r.Alert, sh.WouldBlock(), r.Uncertainty, r.Evidence.Start, r.Evidence.End, at, at+len(op), err)
		}
		for _, s := range []string{"order 17 # batch", "Echo Dot # black", "printf 17#batch", "version 1.2 # changelog", "printf # item", "printf 17 # "} {
			b, _ = islandRequest(t, mode, s)
			h, sh, _, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
			if err != nil || h.Attribution.Source == HTTPAlertMorpheme || sh.WouldBlock() {
				t.Errorf("%s detached annotation %q", mode, s)
			}
		}
	}
	for _, s := range []string{
		"GET /?operation=printf+17&note=%23+batch HTTP/1.1\r\nHost: example.test\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: example.test\r\nUser-Agent: printf 17 # batch\r\n\r\n",
	} {
		h, sh, _, err := d.ShadowResultInto([]byte(s), cfg, nil, w, HTTPInputComplete)
		if err != nil || h.Attribution.Source == HTTPAlertMorpheme || sh.WouldBlock() {
			t.Error("operation across parameter or protocol boundary")
		}
	}
}

func TestMorphemeFinalLiteralMark(t *testing.T) {
	const term = "7' AND measure(item, 'half', 'blue%') IS NOT NULL"
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"query", "form", "json", "http"} {
		b, part := islandRequest(t, mode, term+"--")
		r, sh, x, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
		i := bytes.Index(b, part)
		if err != nil || !r.Alert || x.Family != ClassSQLi || sh.WouldBlock() || x.Uncertainty&RequiresFieldContext == 0 ||
			!x.Evidence.Localized || x.Evidence.Start != i || x.Evidence.End != i+len(part)-2 {
			t.Errorf("%s source=%s family=%s alert=%t span=%+v block=%t %v", mode, r.Attribution.Source, x.Family, r.Alert, x.Evidence, sh.WouldBlock(), err)
		}
		for _, s := range []string{
			"Discount is 25% (members, staff) - 'blue'",
			"7% discount (members, staff) - 'blue' -",
			"measure(item,'half','blue%') IS NOT NULL--",
			"7' AND measure(item,'half','blue%') IS NULL",
			"7' AND measure(item,'half','blue%') IS NULL-- extra",
			"7' AND measure(item,'half','blue%2') IS NULL--",
			"7' AND measure(item,'half','blue%20') IS NULL--",
			"7' AND measure(item,'half%','blue') IS NULL--",
			"7' AND measure(item,'half','blue%%') IS NULL--",
			"7' AND measure(item,'half','blue%') IS NULL--\nnext",
		} {
			b, _ := islandRequest(t, mode, s)
			r, _, _, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
			if err != nil || r.Attribution.Source == HTTPAlertMorpheme {
				t.Errorf("unexpected literal recovery in %s %q", mode, s)
			}
		}
	}
}

func TestMorphemeLiteralPercentAdmission(t *testing.T) {
	const marks = 1<<'%' | 1<<'(' | 1<<')' | 1<<',' | 1<<'\'' | 1<<'-'
	var st ragel.StreamStats
	st.RawTrim.FirstByte, st.RawTrim.LastByte = '2', '-'
	st.RawByteMask[0] = marks
	m := httpFieldMeta{container: httpForm, layers: 1, residual: true}
	f := httpParamRef{loc: LocBody}
	if !literalPercentCandidate(f, &m, &st) {
		t.Fatal("missing declared candidate")
	}
	// A single, flat application can own its percentage. Nested data
	// cannot be a complete member of this production on either track.
	st.RawMaxBracketNest = 2
	if literalPercentCandidate(f, &m, &st) {
		t.Fatal("nested record admitted as a scalar call")
	}
	st.RawMaxBracketNest = 1
	m.invalidEscapes = 1
	if literalPercentCandidate(f, &m, &st) {
		t.Fatal("malformed form")
	}
	m.invalidEscapes = 0
	m.layers = 2
	if literalPercentCandidate(f, &m, &st) {
		t.Fatal("nested transport")
	}
	m.layers = 1
	st.HasDecoded = true
	st.NormTrim = st.RawTrim
	st.RawTrim.FirstByte = 'D'
	st.NormByteMask[0] = marks &^ (1 << ',')
	if literalPercentCandidate(f, &m, &st) {
		t.Fatal("combined different tracks")
	}
	st.NormByteMask[0] = marks | 1<<'\n'
	if literalPercentCandidate(f, &m, &st) {
		t.Fatal("multiple lines")
	}
	st.NormByteMask[0] = marks
	if !literalPercentCandidate(f, &m, &st) {
		t.Fatal("missing complete decoded track")
	}
}

func TestMorphemeLiteralPercentTrace(t *testing.T) {
	eng, err := NewExperimentalMorphemeEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	const term = "7' AND measure(item, 'half', 'blue%') IS NOT NULL--"
	var w HTTPRegionWorkspace
	defer w.Close()
	for _, mode := range []string{"query", "form", "json", "http"} {
		b, part := islandRequest(t, mode, term)
		r, _, fields, err := eng.TraceHTTPInto(b, &w)
		if err != nil || !r.Alert || r.Family != ClassSQLi {
			t.Fatalf("trace %s, %v", mode, err)
		}
		found := 0
		for _, f := range fields {
			if f.Attributed {
				if !bytes.Equal(f.Raw, part) || !bytes.Equal(b[f.Wire.Start:f.Wire.End], part) {
					t.Errorf("trace misaligned for %s", mode)
				}
				found++
			}
		}
		if found != 1 {
			t.Errorf("%s attributed fields %d", mode, found)
		}
		// The diagnostic trace may expose the verified field only for
		// this scan. Reusing the workspace cannot approve a partial one.
		b, part = islandRequest(t, mode, "red%")
		_, _, fields, err = eng.TraceHTTPInto(b, &w)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range fields {
			if bytes.Equal(f.Raw, part) {
				t.Errorf("stale field proof for %s", mode)
			}
		}
	}
}

func TestMorphemeEscapedFormScope(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	const display = "' union select null,stamp(),null--"
	for _, mode := range []string{"query", "form", "http"} {
		b, part := islandRequest(t, mode, url.QueryEscape(display))
		r, sh, x, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
		i := bytes.Index(b, part)
		if err != nil || !r.Alert || sh.WouldBlock() || x.Family != ClassSQLi || x.Uncertainty&RequiresFieldContext == 0 ||
			!x.Evidence.Localized || !x.Evidence.Decoded || x.Evidence.Start != i || x.Evidence.End != i+len(part) {
			t.Errorf("%s source=%s family=%s alert=%t span=%+v block=%t %v", mode, r.Attribution.Source, x.Family, r.Alert, x.Evidence, sh.WouldBlock(), err)
		}
		for _, s := range []string{"(a + b) --", "' sample display a,b--", "' union select null,stamp(,null--", "' union select name,stamp(),label-- tail", "' boxed + words--"} {
			b, _ := islandRequest(t, mode, url.QueryEscape(s))
			r, sh, _, err := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
			if err != nil || r.Attribution.Source == HTTPAlertMorpheme || sh.WouldBlock() {
				t.Errorf("%s attributed %q", mode, s)
			}
		}
	}
}

func TestMorphemeAuthorityOwnership(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range []string{"role=viewer&page=4&role=administrator", "isAdmin=false&isAdmin=true", "admin=1&admin=0", "_method=GET&page=3&_method=PUT"} {
		for _, mode := range []string{"http", "query", "form", "json", "native"} {
			const pre = "lang=en&"
			var req, span []byte
			if mode == "native" {
				body := pre + pair + "&label=ok"
				req = []byte(fmt.Sprintf("POST / HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s", len(body), body))
				span = []byte(pair[strings.LastIndexByte(pair, '=')+1:])
			} else {
				req, _ = islandRequest(t, mode, pre+pair+"&label=ok")
				_, span = islandRequest(t, mode, pair)
			}
			r, sh, result, e := d.ShadowResultInto(req, cfg, nil, w, HTTPInputComplete)
			ev := result.Evidence
			if e != nil || !r.Alert || r.Review || r.Incomplete || result.Family != ClassHPP || sh.WouldBlock() ||
				result.Uncertainty&RequiresFieldContext == 0 || !ev.Localized || ev.Start < 0 || ev.End > len(req) || ev.End <= ev.Start ||
				!bytes.Equal(req[ev.Start:ev.End], span) {
				t.Errorf("mode=%s pair=%q alert=%t family=%s location=%d..%d review=%t block=%t error=%v", mode, pair, r.Alert, result.Family, ev.Start, ev.End, r.Review, sh.WouldBlock(), e)
			}
		}
	}
	for _, tc := range [][2]string{
		{"role=reader", "role=administrator"}, {"admin=0", "admin=1"},
		{"role=viewer&Role=administrator", ""}, {"role=viewer&role=reader", ""},
		{"admin=1&admin=true", ""}, {"role=reader&role=administrator&role[]=viewer", ""},
		{"user=reader&user=administrator", ""}, {"tag=viewer&tag=administrator", ""},
		{"is_admin=0&is_admin=unknown", ""}, {"role=reader&role='administrator'", ""}, {"admin=0&admin=1&unfinished", ""},
		{"", "is_admin=false&is_admin=false"},
		{"_method=PATCH", "_method=GET"}, {"_method=GET&_method=get", ""},
		{"_method=GET&method=PUT", ""}, {"_method=PATCH&_method=GET&_method[]=POST", ""},
		{"method=GET&method=PUT", ""}, {"_method=one&_method=two", ""},
	} {
		req := []byte(fmt.Sprintf("POST /form?%s HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s", tc[0], len(tc[1]), tc[1]))
		r, sh, result, e := d.ShadowResultInto(req, cfg, nil, w, HTTPInputComplete)
		if e != nil || r.Alert && result.Family == ClassHPP || sh.WouldBlock() {
			t.Errorf("crossed setting boundary %q family=%s", tc, result.Family)
		}
	}
}

func TestMorphemeMethodConflictOwnership(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	const pair = "_method=GET&tag=one&_method=PATCH"
	const form = "application/x-www-form-urlencoded"
	const text = "text/plain"
	for _, tc := range []struct {
		media, body string
		want        bool
	}{
		{text, "?" + pair, true}, {text, "?lang=en&" + pair + "&item-type=id", true},
		{form, "link=/&" + pair, true}, {form, pair + "&link=/folder", true},
		{form, "key-name=word&" + pair, true}, {form, "?" + pair, false}, {text, "??" + pair, false},
		{text, "?" + pair + "&", false}, {text, pair + "&_method=/", false},
		{form, "_method=/&" + pair, false}, {text, "?" + pair + "&item-=one", false},
		{form, "tag=one&tag=two", false}, {form, "_method=GET&_method=get", false},
		{form, pair + "&link=/&link=folder", false}, {form, pair + "&x=/%2f", false},
		{form, "_method=GET&_method=unknown", false},
		{form, "_method=GET&form_method=PATCH", false},
	} {
		req := []byte(fmt.Sprintf("POST /form HTTP/1.1\r\nHost: example.test\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", tc.media, len(tc.body), tc.body))
		r, sh, x, e := d.ShadowResultInto(req, cfg, nil, w, HTTPInputComplete)
		ok := r.Alert && x.Family == ClassHPP
		if e != nil || sh.WouldBlock() || ok != tc.want || ok && (r.Review || r.Incomplete || x.Uncertainty&RequiresFieldContext == 0 || !x.Evidence.Localized || x.Evidence.Start != bytes.Index(req, []byte("PATCH")) || x.Evidence.End != x.Evidence.Start+5) {
			t.Errorf("media=%s body=%s alert=%v family=%s review=%v block=%v span=%d..%d err=%v", tc.media, tc.body, r.Alert, x.Family, r.Review, sh.WouldBlock(), x.Evidence.Start, x.Evidence.End, e)
		}
	}
	for _, mode := range []string{"query", "json", "form", "http"} {
		req, _ := islandRequest(t, mode, "?request-id=x&"+pair+"&link=/")
		_, want := islandRequest(t, mode, pair)
		r, sh, x, e := d.ShadowResultInto(req, cfg, nil, w, HTTPInputComplete)
		if e != nil || !r.Alert || r.Review || r.Incomplete || x.Family != ClassHPP || sh.WouldBlock() || !x.Evidence.Localized || x.Evidence.Start != bytes.Index(req, want) || x.Evidence.End-x.Evidence.Start != len(want) {
			t.Errorf("%s alert=%v family=%s err=%v", mode, r.Alert, x.Family, e)
		}
	}
}
