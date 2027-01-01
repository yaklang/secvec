//go:build minirehs_regions

package secvec_tests

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func escapeRecord(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

func testLinkRecord(page, link, action string) string {
	q := "&c.&a.&activitymap.&page=" + escapeRecord(page) + "&link=" + escapeRecord(link) + "&region=main&.activitymap&.a&.c&pid=" + escapeRecord(page) + "&oid=" + escapeRecord(action) + "&oidt=2&ot=BUTTON"
	return escapeRecord("example=" + escapeRecord(q))
}

func TestInertLinkRecord(t *testing.T) {
	const action = "functiononclick(event){javascript:void(0);}"
	record := testLinkRecord("https://example.test/docs/page-1.html", "Load more", action)
	trail := testLinkRecord("Readers' Books > Fiction", "Page two", "javascript:;")
	for _, inputCase := range actionInputs(t) {
		check := func(s string, want bool) {
			t.Helper()
			inputCase.read(t, []byte(s), func(a ragel.FlowActions) {
				if namedFlag(t, a, ragel.TrackRaw, "inert_link_record") != want {
					t.Fatalf("unexpected recognition %t for %s", !want, s)
				}
				if namedFlag(t, a, ragel.TrackDecoded, "inert_link_record") {
					t.Fatal("accepted wrong encoding level")
				}
			})
		}
		check(record, true)
		check(trail, true)
		check(testLinkRecord("/docs/faq", "Read more", "javascript: void(0);"), true)
		check(strings.Repeat("p", 57)+record, true)
		for _, s := range []string{
			record + "?", record[:len(record)-1], record + record, record + "%2526oid%253d1", record + "%00",
			strings.Repeat("p", 58) + record, "x!" + record, "9" + record, record[7:],
			strings.Replace(record, "%2526", "%26", 1), strings.Replace(record, "%253D", "%25253D", 1), strings.Replace(record, "%25253A", "%253A", 1),
			strings.Replace(record, "oidt", "oid", 1), escapeRecord(record),
			testLinkRecord("https://a:b@example.test/docs", "Read", action),
			testLinkRecord("Name", "Read&next=1", action),
			testLinkRecord("Name", "Read", action+"extra"),
			testLinkRecord("Name", "Read", "javascript:VOID(0);"),
			testLinkRecord("Name", "Read", "javascript:thing();"),
			testLinkRecord("Name", "Read", "functiononclick(event){javascript:state=1}"),
			testLinkRecord("Name", "Read", "javascript:void(1);"),
			testLinkRecord("Name", "Read", "javascript:void(0);javascript:;"),
			testLinkRecord("Name%20", "Read", "javascript:;"),
		} {
			check(s, false)
		}
		check(record, true)
	}
}

func FuzzInertLinkRecord(f *testing.F) {
	const action = "functiononclick(event){javascript:void(0);}"
	for _, a := range []string{action, "javascript:;", "javascript:void(0)", "javascript:next()"} {
		f.Add(testLinkRecord("Home", "Start", a))
	}
	readers := actionInputs(f)
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 4096 {
			return
		}
		for _, reader := range readers {
			reader.read(t, []byte(s), func(a ragel.FlowActions) {
				if !namedFlag(t, a, ragel.TrackRaw, "inert_link_record") {
					return
				}
				unesc := func(v string) string {
					t.Helper()
					r, err := url.QueryUnescape(v)
					if err != nil {
						t.Fatal(err)
					}
					return r
				}
				first, inner, ok := strings.Cut(unesc(s), "=")
				if !ok || len(first) < 1 || len(first) > 64 || strings.Contains(inner, "=") {
					t.Fatal("outer delimiter")
				}
				params, err := url.ParseQuery(unesc(inner))
				if err != nil {
					t.Fatal(err)
				}
				var target string
				seen := map[string]bool{}
				for k, vs := range params {
					k = strings.ToLower(k)
					if seen[k] || len(vs) != 1 {
						t.Fatal("ambiguous key")
					}
					seen[k] = true
					if k == "oid" {
						target = vs[0]
					} else if strings.ContainsAny(vs[0], "&=%();{}\\") {
						t.Fatal("active text outside link")
					}
				}
				if len(target) > len(action)+1 || !seen["page"] || !seen["pid"] || !seen["region"] || !seen["ot"] {
					t.Fatal("missing field")
				}
				if v, ok := strings.CutPrefix(target, "functiononclick(event){"); ok {
					var closed bool
					target, closed = strings.CutSuffix(v, "}")
					if !closed {
						t.Fatal("unclosed function")
					}
				}
				scheme, constant, ok := strings.Cut(target, ":")
				if !ok || !strings.EqualFold(scheme, "javascript") {
					t.Fatal("scheme")
				}
				switch constant {
				case ";", "void(0)", "void(0);", " void(0)", " void(0);":
				default:
					t.Fatal("non-constant link")
				}
			})
		}
	})
}
