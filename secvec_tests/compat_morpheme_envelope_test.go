package secvec_tests

import (
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
)

func TestMorphemeTextPartOwnership(t *testing.T) {
	const form = "--Marker73\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nBlue sky today\r\n--Marker73--\r\n"
	o := morpheme.NewWorkspace()
	for _, text := range []string{form, strings.ReplaceAll(form, "Marker73", "--PhaseKind"), strings.TrimSuffix(form, "\r\n")} {
		for _, mode := range []morpheme.InputMode{morpheme.ModeQuery, morpheme.ModeForm} {
			raw := url.QueryEscape(text)
			w := reduceEvidenceField(o, []byte(raw), mode, morpheme.FieldRequest{})
			record := secvec.ProjectRecord(w)
			if record.Role != secvec.TextRecordPart || !record.Supports(secvec.Dim2xSubCRLFHeaderSplit) || record.Supports(secvec.DimPrimSensitivePath) {
				t.Errorf("part lost in mode %d, role %d", mode, record.Role)
			}
		}
	}
	for _, bad := range []string{
		form + form, form + "next", strings.Replace(form, "Marker73", "Marker74", 1),
		strings.Replace(form, "Marker73", "marker73", 1), strings.Replace(form, "--Marker", "---Marker", 1),
		strings.Replace(form, "name=", "filename=", 1), strings.Replace(form, "name=", "name==", 1),
		strings.Replace(form, "\r\n\r\n", "\r\nExtra: text\r\n\r\n", 1),
		strings.Replace(form, "Blue sky", "Blue; sky", 1), strings.Replace(form, "sky", "sky\r\nNext: bar", 1),
		strings.Replace(form, "sky", "<note>", 1), strings.Replace(form, "\r\n", "\n", 1),
		strings.Replace(form, "name=", "name=\t", 1),
	} {
		w := reduceEvidenceField(o, []byte(url.QueryEscape(bad)), morpheme.ModeQuery, morpheme.FieldRequest{})
		record := secvec.ProjectRecord(w)
		if record.Role != 0 || record.Supports(secvec.Dim2xSubCRLFHeaderSplit) {
			t.Errorf("invalid envelope %q", bad)
		}
	}
	var v secvec.PVec2x
	v[secvec.Dim2xSubCRLFHeaderSplit], v[secvec.Dim2xMultiPrimConfirm] = 1, 1
	if !v.IsolatedRecordSignal(secvec.Dim2xSubCRLFHeaderSplit) {
		t.Fatal("lost single family")
	}
	for _, d := range []int{secvec.DimPrimTautology, secvec.DimPrimSensitivePath, secvec.Dim2xSubURLAuthorityRisk, secvec.Dim2xShortProbeRisk, secvec.Dim2xFormatProtoAnomaly} {
		v[d] = 1
		if v.IsolatedRecordSignal(secvec.Dim2xSubCRLFHeaderSplit) {
			t.Fatalf("lost independent coordinate %d", d)
		}
		v[d] = 0
	}
}

func TestMorphemeRecordLengthBinding(t *testing.T) {
	o := morpheme.NewWorkspace()
	const text = "POST /demo HTTP/1.1\r\nHost: data.test\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\r\n{\"n\":1}"
	for _, v := range []string{text, strings.Replace(text, "application/json", "application/json; charset=UTF-8", 1)} {
		for _, mode := range []morpheme.InputMode{morpheme.ModeForm, morpheme.ModeQuery} {
			w := reduceEvidenceField(o, []byte(url.QueryEscape(v)), mode, morpheme.FieldRequest{})
			record := secvec.ProjectRecord(w)
			if record.Role != secvec.TextRecordMessage || !record.Supports(secvec.Dim2xSubCRLFHeaderSplit) {
				t.Errorf("layout role=%d mode=%d", record.Role, mode)
			}
		}
	}
	for _, bad := range []string{
		text + "\r\n", text + text, text + " ", strings.Replace(text, "7", "8", 1),
		strings.Replace(text, "7", "07", 1), strings.Replace(text, "7", "6", 1),
		strings.Replace(text, "Content-Length", "Next: data\r\nContent-Length", 1),
		strings.Replace(text, "Content-Type", "Content-Length: 7\r\nContent-Type", 1),
		strings.Replace(text, "Host:", " Host:", 1),
		strings.Replace(text, "application/json", "application/xml", 1),
		strings.Replace(text, "7\r\n\r\n{\"n\":1}", "13\r\n\r\n{\"n\":1,\"n\":2}", 1),
		strings.Replace(text, "7\r\n\r\n{\"n\":1}", "10\r\n\r\n{\"n\":\"$!\"}", 1),
		strings.Replace(text, "POST /demo", "POST /../demo", 1),
	} {
		w := reduceEvidenceField(o, []byte(url.QueryEscape(bad)), morpheme.ModeForm, morpheme.FieldRequest{})
		record := secvec.ProjectRecord(w)
		if record.Role != 0 || record.Supports(secvec.Dim2xSubCRLFHeaderSplit) {
			t.Errorf("invalid message accepted %q", bad)
		}
	}
}

func TestMorphemeClosedFormRecords(t *testing.T) {
	o := morpheme.NewWorkspace()
	message := func(body string) string {
		return fmt.Sprintf("POST /report/items HTTP/1.1\r\nHost: test.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	}
	for _, body := range []string{"page=2&size=8", "key=alpha&view=grid", "when=2025"} {
		for _, mode := range []morpheme.InputMode{morpheme.ModePayload, morpheme.ModeQuery, morpheme.ModeForm} {
			text := message(body)
			if mode != morpheme.ModePayload {
				text = url.QueryEscape(text)
			}
			w := reduceEvidenceField(o, []byte(text), mode, morpheme.FieldRequest{})
			record := secvec.ProjectRecord(w)
			if record.Role != secvec.TextRecordMessage || !record.Supports(secvec.Dim2xSubCRLFHeaderSplit) {
				t.Errorf("valid record mode %d, role %d, body %s", mode, record.Role, body)
			}
		}
	}
	s := message("page=2&size=8")
	bad := []string{s + s, s + "\r\n", strings.Replace(s, "13\r\n", "14\r\n", 1), strings.Replace(s, "POST", "HOST", 1), strings.Replace(s, "x-www", "x+www", 1), strings.Replace(s, "form-urlencoded", "form-declared", 1), strings.Replace(s, "Content-Type:", "Content-Type: application/json\r\nContent-Type:", 1), strings.Replace(s, "x-www-form-urlencoded", "json", 1)}
	for _, body := range []string{"page=8&page=2", "a=1&A=2", "&x=2", "v==3", "x=1&", "x=1&&y=3", "v=", "x=1;y=5", "v=a%26b", "v=a+b", "v=01", "x=\"b\"", "x=2\r\nMore: text", "q[]=a", "a=true&b=2&b=3", "{}"} {
		bad = append(bad, message(body))
	}
	for i, text := range bad {
		w := reduceEvidenceField(o, []byte(url.QueryEscape(text)), morpheme.ModeForm, morpheme.FieldRequest{})
		record := secvec.ProjectRecord(w)
		if record.Role != 0 || record.Supports(secvec.Dim2xSubCRLFHeaderSplit) {
			t.Errorf("unproven form %d", i)
		}
	}
}

func TestMorphemeTextHeaderRange(t *testing.T) {
	const s = "POST /report/items HTTP/1.1\r\nHost: test.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 13\r\n\r\npage=2&size=8"
	o := morpheme.NewWorkspace()
	w := reduceEvidenceField(o, []byte(s), morpheme.ModePayload, morpheme.FieldRequest{})
	for _, header := range []string{"\r\nHost:", "\r\nContent-Type:", "\r\nContent-Length:"} {
		start := strings.Index(s, header)
		end := start + len(header)
		e := secvec.PayloadMatch{Localized: true, ByteStart: start, ByteEnd: end}
		if !e.SupportedRecordHeader(w) {
			t.Fatalf("valid header %q", header)
		}
		for _, bad := range []secvec.PayloadMatch{{Localized: true, ByteStart: start + 2, ByteEnd: end}, {Localized: true, ByteStart: start, ByteEnd: end + 1}, {Localized: true, Decoded: true, ByteStart: start, ByteEnd: end}, {ByteStart: start, ByteEnd: end}, {Localized: true, ByteStart: 0, ByteEnd: len(s)}} {
			if bad.SupportedRecordHeader(w) {
				t.Fatal("unrelated evidence discharged")
			}
		}
	}
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	result, err := m.DetectPayload([]byte(s))
	if err != nil || result.Alert || result.Review || result.Incomplete || result.Family != "" {
		t.Errorf("form text: alert=%t review=%t source=%v family=%s chain=%s span=%d..%d err=%v", result.Alert, result.Review, result.Source, result.Family, result.Evidence.DominantChain, result.Evidence.ByteStart, result.Evidence.ByteEnd, err)
	}
}

func TestMorphemeClosedSectionOwnership(t *testing.T) {
	const first = "POST /sample HTTP/1.1\r\nHost: example.test\r\n"
	const length = "Content-Length: 3"
	const second = "content-length: 4"
	const body = "\r\n\r\nabc"
	const both = length + "\r\n" + second
	o := morpheme.NewWorkspace()
	for _, tc := range []struct{ head, expected string }{
		{first + both, both},
		{first + "Content-Length: -3", "Content-Length: -3"},
		{first + length, ""},
		{first + length + "\r\n" + length, ""},
		{first + length + "\r\nX-Content-Length: 4", ""},
		{first + length + "\r\nBad line\r\n" + second, ""},
		{first + length + "\r\n\r\n" + second, ""},
		{first + "Content-Length: -0", ""},
		{first + "Content-Length: 0x0", ""},
		{first + "Content-Length: +3", ""},
		{first + "Content-Length: -3.5", ""},
		{first + "Content-Length: 9999999999999999999999\r\n" + second, ""},
		{strings.Replace(first, "1.1", "1.2", 1) + both, ""},
		{strings.Replace(first, "Host:", "Note:", 1) + both, ""},
		{strings.Replace(first, "example.test", "example.test/path", 1) + both, ""},
		{"Example of " + first + both, ""},
	} {
		for _, mode := range []morpheme.InputMode{morpheme.ModePayload, morpheme.ModeHTTPField, morpheme.ModeQuery, morpheme.ModeForm} {
			data, want := tc.head+body, tc.expected
			decoded := mode == morpheme.ModeQuery || mode == morpheme.ModeForm
			if decoded {
				data = url.QueryEscape(data)
				want = url.QueryEscape(want)
			}
			d := assessEvidence(t, secvec.IslandMessageConflict, reduceEvidenceField(o, []byte(data), mode, morpheme.FieldRequest{}))
			if d.Recovered != (want != "") || d.Recovered && (d.Family != secvec.ClassHTTPSmuggling || !d.Contextual || d.Score != 0 || d.Decoded != decoded || data[d.RawStart:d.RawEnd] != want) {
				t.Errorf("%s mode=%d got %+v", tc.head, mode, d)
			}
		}
	}
	for _, s := range []string{first + both, first + both + "\r\n", first + both + "\r\n\r\n", "    " + first + both + body, "~~~\r\n" + first + both + body + "\r\n~~~"} {
		if assessEvidence(t, secvec.IslandMessageConflict, reduceEvidenceField(o, []byte(s), morpheme.ModePayload, morpheme.FieldRequest{})).Recovered {
			t.Errorf("incomplete or example %q", s)
		}
	}
}
