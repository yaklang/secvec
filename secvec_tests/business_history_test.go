//go:build minirehs_regions

package secvec_tests

import (
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

// Small independent controls derived from historical business regressions.
// No production captures, training examples or reference detector are used.
// Each row identifies a case in the main repository and exercises the
// declaration, the actual detector, and the public detached result.
func TestFeatureBusinessPatchControls(t *testing.T) {
	type patch struct {
		revision, oldTest, name    string
		wire                       string
		container, field, spelling string
	}
	const end = " HTTP/1.1\r\nHost: example.test\r\n\r\n"
	const jsonType = "application/json"
	cases := []patch{
		{"82fe772", "TestOrdinaryWireFramingAndPaths", "calendar", "GET /calendar/2026/12/29?view=monthly" + end, "query", "view", "monthly"},
		{"82fe772", "TestOrdinaryWireFramingAndPaths", "directory", "GET /docs/guide/index.html?lang=zh-CN" + end, "query", "lang", "zh-CN"},
		{"98a23fe", "TestEncodingEvidencePriority", "spaces", "GET /catalog?caption=blue%20sky" + end, "query", "caption", "blue%20sky"},
		{"98a23fe", "TestEncodingEvidencePriority", "form-delimiters", post(formType, "caption=blue%26green%3Dmint"), "form", "caption", "blue%26green%3Dmint"},
		{"5c45124", "TestPassiveLinksKeepTheirFieldRole", "icon", post(jsonType, "{\"icon\":\"https://assets.example.test/icons/mint.png\"}"), "json", "icon", "https://assets.example.test/icons/mint.png"},
		{"5c45124", "TestPassiveLinksKeepTheirFieldRole", "image", "GET /gallery?image=assets/green.jpg" + end, "query", "image", "assets/green.jpg"},
		{"c4df1e5", "TestPassiveLinksKeepTheirFieldRole", "thumbnail", post(jsonType, "{\"thumbnail\":\"/gallery/pears.webp\",\"caption\":\"青梨\"}"), "json", "caption", "青梨"},
		{"4f36b1a", "TestHTTPUploadHandlerPathIsNotAnUploadedFilename", "handler", "GET /upload/handler?display=photo.jpg" + end, "query", "display", "photo.jpg"},
		{"4f36b1a", "TestHTTPUploadHandlerPathIsNotAnUploadedFilename", "progress", "GET /upload/status?name=notes.txt" + end, "query", "name", "notes.txt"},
		{"1a1f241", "TestEmbeddedSerializationTextBoundaries", "document", post(jsonType, "{\"title\":\"Chapter 2: A short reading list\"}"), "json", "title", "Chapter 2: A short reading list"},
		{"8212bb0", "TestFastHTTPASCIIZeroULPParity", "measurement", post(formType, "amount=120.50&sensor=greenhouse"), "form", "amount", "120.50"},
		{"b255751", "TestDelayedHTTPScalarProjectionParity", "theme", "GET /display HTTP/1.1\r\nCookie: theme=lightBlue20\r\n\r\n", "cookie", "theme", "lightBlue20"},
		{"bf3760d", "TestMorphemeEquivalentJSONControl", "formula", post(jsonType, "{\"note\":\"price(sum(item))\"}"), "json", "note", "price(sum(item))"},
		{"f15dc16", "TestMorphemeHTTPDeclaredSingleView", "number", post(formType, "item=2048"), "form", "item", "2048"},
	}
	x := detector(t)
	for _, tc := range cases {
		t.Run(tc.revision+"/"+tc.oldTest+"/"+tc.name, func(t *testing.T) {
			m := checkFrame(t, plans.Request(), tc.wire)
			if m.stats.Consumed != len(tc.wire) || m.status&(ragel.Partial|ragel.Overflow) != 0 {
				t.Fatalf("framing consumed %d/%d status=%d", m.stats.Consumed, len(tc.wire), m.status)
			}
			// The payload control is always its own field, never re-fed by
			// the production framing adapter. Compare only identical views.
			want := vecplan.Payload([]byte(tc.spelling))
			pos := strings.LastIndex(tc.wire, tc.spelling)
			if tc.container != "json" {
				role := map[string]ragel.Role{"query": plans.QueryValue, "form": plans.FormValue, "cookie": plans.CookieValue}[tc.container]
				seen := 0
				for _, f := range m.only(role) {
					if f.RawStart != pos+base {
						continue
					}
					seen++
					if f.Raw != want.Raw || f.RawEnd != base+pos+len(tc.spelling) {
						t.Errorf("different raw spelling at role %d", role)
					}
				}
				if seen != 1 {
					t.Errorf("matching role occurrences=%d", seen)
				}
			}
			r := x.run(t, tc.wire)
			seen := 0
			for i, f := range x.trace {
				if f.Container != tc.container || f.Name != tc.field || f.Component != "value" {
					continue
				}
				seen++
				x.assertSource(t, tc.wire, i, tc.spelling, pos)
			}
			if seen != 1 {
				t.Errorf("retained source occurrences=%d", seen)
			}
			raw := []byte(tc.wire)
			got, shadow, out, err := x.d.ShadowResultInto(raw, x.c, nil, x.w, sv.HTTPInputComplete)
			if err != nil {
				t.Fatal(err)
			}
			if r.Alert || r.Incomplete || got.Alert != r.Alert || got.Review != r.Review || got.Incomplete != r.Incomplete ||
				got.Evidence != r.Evidence || got.Attribution != r.Attribution || out.Alert != r.Alert || out.Review != r.Review || shadow.WouldBlock() || out.HasSerializedContent() {
				t.Errorf("control alert=%t review=%t incomplete=%t attribution=%+v blocked=%t serialized=%t", r.Alert, r.Review, r.Incomplete, r.Attribution, shadow.WouldBlock(), out.HasSerializedContent())
			}
			again, err := x.d.DetectResultInto(raw, x.c, nil, x.w, sv.HTTPInputComplete)
			if err != nil || !reflect.DeepEqual(again, out) || math.IsNaN(out.RiskScore) || out.RiskScore < 0 || out.RiskScore > 1 {
				t.Errorf("detached result differs with shadow enabled or invalid score: %v", err)
			}
		})
	}
}
