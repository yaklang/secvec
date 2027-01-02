//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func TestMorphemeMappingFieldScope(t *testing.T) {
	_, cfg, w := screenWorker(t)
	w.SetFramingOptions(secvec.HTTPFramingOptions{WireMessage: true})
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	engine, err := secvec.NewExperimentalMorphemeEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	spaced := strings.ReplaceAll(pageMapping, " ", "\t")
	s := "\t" + spaced + "\r\n"
	enc, _ := json.Marshal(s)
	quoted := string(enc)
	p, _ := json.Marshal(spaced)
	js := string(p[1 : len(p)-1])
	escape := url.QueryEscape(s)
	escaped := url.QueryEscape(spaced)
	attachment := func(name, content string) string {
		body := "--demo\r\nContent-Disposition: form-data; name=\"page\"" + name + "\r\nContent-Type: text/plain\r\n\r\n" + content + "\r\n--demo--\r\n"
		return fmt.Sprintf("POST /pages HTTP/1.1\r\nHost: example.test\r\nContent-Type: multipart/form-data; boundary=demo\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	}
	dispatch := localeFilter + "\r\n" + localePage
	quotedDispatch, _ := json.Marshal(dispatch)
	controlled := url.QueryEscape(dispatch)
	const name = "; filename=\"pages.conf\""
	for _, tc := range []struct{ mode, input, evidence string }{
		{"query", "file=page.conf&content=" + url.QueryEscape(calendarBlock), url.QueryEscape(calendarBlock)},
		{"form", "file=page.ini&content=" + url.QueryEscape(localStartup), url.QueryEscape(localStartup)},
		{"json", "{\"filename\":\"page.ini\",\"content\":\"" + localStartup + "\"}", localStartup},
		{"http", attachment(name, calendarBlock), calendarBlock},
		{"query", "file=page.conf&content=" + controlled, controlled},
		{"form", "content=" + controlled + "&filename=page.conf", controlled},
		{"json", "{\"file\":\"sample.conf\",\"content\":" + string(quotedDispatch) + "}", string(quotedDispatch[1 : len(quotedDispatch)-1])},
		{"json", "{\"file\":\"sample.conf\",\"content\":" + string(quotedDispatch) + ",\"content\":null}", ""},
		{"http", attachment(name, dispatch), dispatch},
		{"http", attachment("", dispatch), ""},
		{"query", "note=" + controlled + "&filename=list.txt", ""},
		{"form", "file=config.txt&content=" + url.QueryEscape(controlled), ""},
		{"form", "file=config.txt&content=" + strings.Replace(controlled, "%25", "%", 1), ""},
		{"form", "file=config.txt&content=" + controlled + "&data=no", ""},
		{"form", "file=config.txt&content=" + controlled + "&filename=extra", ""},
		{"json", "{\"file\":\"sample.conf\",\"child\":{\"content\":" + string(quotedDispatch) + "}}", ""},
		{"query", "file=page.conf&content=" + escape, escaped},
		{"form", "content=" + escape + "&file=page.conf", escaped},
		{"json", `{"filename":"page.conf","content":` + quoted + `}`, js},
		{"json", `{"items":[{"content":` + quoted + `,"filename":"page.conf"}]}`, js},
		{"query", "file=page.conf&content=" + url.QueryEscape(pageMapping), url.QueryEscape(pageMapping)},
		{"http", attachment(name, s), spaced},
		{"form", "content=" + escape, ""},
		{"query", "file=page.conf&content=" + url.QueryEscape(escape), ""},
		{"query", "file=page.conf&content=" + escape + "&content=more", ""},
		{"query", "file=page.conf&filename=other.conf&content=" + escape, ""},
		{"query", "file=page.conf&note=" + escape, ""},
		{"query", "file=page.conf&content=AddHandler+server-parsed&more=.shtml", ""},
		{"json", `{"filename":19,"content":` + quoted + `}`, ""},
		{"json", `{"filename":"page.conf","page":{"content":` + quoted + `}}`, ""},
		{"json", `[{"filename":"page.conf"},{"content":` + quoted + `}]`, ""},
		{"json", `{"filename":"page.conf","content":"AddType image/png .png"}`, ""},
		{"json", `{"filename":"page.conf","content":` + quoted + `,"body":"other"}`, ""},
		{"http", "GET /?file=page.conf HTTP/1.1\r\nHost: example.test\r\nUser-Agent: " + pageMapping + "\r\n\r\n", ""},
		{"http", attachment("", s), ""},
		{"http", attachment(name, "AddType text/plain .txt"), ""},
		{"http", strings.Replace(attachment(name, s), "boundary=demo", "boundary=outer", 1), ""},
		{"http", strings.TrimSuffix(attachment(name, s), "--demo--\r\n"), ""},
	} {
		b, err := secvec.FrameModeBytes(tc.mode, tc.input)
		if err != nil {
			t.Fatal(err)
		}
		_, sh, out, err := d.ShadowResultInto(b, cfg, nil, w, secvec.HTTPInputComplete)
		if err != nil {
			t.Fatal(err)
		}
		trace, _, fields, err := engine.TraceHTTPInto(b, w)
		if err != nil || trace.Family != out.Family || trace.Alert != out.Alert {
			t.Errorf("tracing changed decision: %v", err)
		}
		if tc.evidence == "" {
			if out.Family == secvec.ClassFileUpload || sh.Family == secvec.ClassFileUpload {
				t.Errorf("unbound %s mapping %q", tc.mode, tc.input)
			}
			continue
		}
		i := bytes.Index(b, []byte(tc.evidence))
		e := out.Evidence
		attributed := 0
		for _, field := range fields {
			if field.Attributed && i >= field.Wire.Start && i+len(tc.evidence) <= field.Wire.End {
				attributed++
			}
		}
		if attributed != 1 {
			t.Errorf("expected one attributed field for %s, got %d", tc.mode, attributed)
		}
		if !out.Alert || out.Review || out.Family != secvec.ClassFileUpload || sh.WouldBlock() || !out.Coverage.Complete ||
			out.Uncertainty&secvec.RequiresFieldContext == 0 || !e.Localized || e.Field == nil || i < 0 || e.Start != i || e.End != i+len(tc.evidence) {
			t.Errorf("unverified %s mapping: %q %+v %+v", tc.mode, tc.input, out, sh)
		}
	}
}
