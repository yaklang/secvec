//go:build minirehs_regions

package secvec_tests

import (
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func TestClosedPageArgumentBoundaries(t *testing.T) {
	f, cfg, w := screenWorker(t)
	const page = "<!doctype html>\r\n<html><head><title>Hours</title></head><body><h2>Office</h2><p>Open Monday.</p></body></html>\r\n"
	const search = "<html><body><form action=\"/search\"><input name=\"query\" value=\"Books\"></form></body></html>"
	for _, text := range []string{page, search} {
		pair := "content=" + url.QueryEscape(text)
		j, err := json.Marshal(text)
		if err != nil {
			t.Fatal(err)
		}
		for i, raw := range [][]byte{
			[]byte("GET /preview?" + pair + " HTTP/1.1\r\nHost: example.test\r\n\r\n"),
			bulkRequest("application/x-www-form-urlencoded", pair),
			bulkRequest("application/json", `{"content":`+strconv.Quote(text)+"}"),
			bulkRequest("application/json", `{"content":`+string(j)+"}"),
		} {
			got, err := f.ScreenInto(raw, cfg, nil, w)
			if err != nil || got.Alert || got.Review || got.Incomplete {
				t.Errorf("field %d len %d alert %t review %t incomplete %t err %v", i, len(text), got.Alert, got.Review, got.Incomplete, err)
			}
		}
	}
}

func TestPageEscapesStayInOneJSONString(t *testing.T) {
	f, cfg, w := screenWorker(t)
	const doc = "<html><body><h2>Reading room</h2><p>Books</p></body></html>"
	j, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	for i, change := range [][2]string{
		{`\u003e`, ">"},
		{"Reading room", `Reading\u0020room`},
		{"Books", `\u0042ooks`},
		{"body", `bo\u0064y`},
		{"Books", `Books\u003cbr\u003e`},
		{`/html\u003e`, `/html\u003e\nmore`},
		{`/body\u003e`, `/body\u003e","second":"`},
	} {
		value := strings.Replace(string(j), change[0], change[1], 1)
		if value == string(j) {
			t.Fatal(i)
		}
		raw := bulkRequest("application/json", `{"content":`+value+"}")
		got, err := f.ScreenInto(raw, cfg, nil, w)
		if err != nil || got.Resolution&secvec.HTTPResolvedMetadata != 0 {
			t.Errorf("case %d received resolution %d err %v", i, got.Resolution, err)
		}
	}
}

func TestClosedPageAttachmentScope(t *testing.T) {
	f, cfg, w := screenWorker(t)
	const page = "<!doctype html>\n<html><head><title>News</title></head><body><h1>Today</h1><p>Local events.</p></body></html>\n"
	const ct = "multipart/form-data; boundary=ExampleX"
	part := func(field, filename, media, text string) []byte {
		return formPart(field, "; filename=\""+filename+"\"\r\nContent-Type: "+media, []byte(text))
	}
	test := func(media string, pieces ...[]byte) secvec.HTTPFilterResult {
		t.Helper()
		got, err := f.ScreenInto(bulkRequest(media, string(formBody(pieces...))), cfg, nil, w)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	for _, media := range []string{"text/html", "application/octet-stream"} {
		g := test(ct, part("report", "news_01.HTML", media, page))
		if !g.BaseAlert || g.Alert || g.Review || g.Incomplete || g.Resolution&secvec.HTTPResolvedMetadata == 0 {
			t.Errorf("%s base %t alert %t review %t incomplete %t resolution %d", media, g.BaseAlert, g.Alert, g.Review, g.Incomplete, g.Resolution)
		}
	}
	const media = "application/octet-stream"
	for i, piece := range [][]byte{
		part("file", "news.log", media, page),
		part("file", "news.en.html", media, page),
		part("file", "news.htm", "application/xml", page),
		part("file", "news.htm", media+"\r\nContent-Transfer-Encoding: binary", page),
		part("file", "news.htm", media, page+"tail"),
		part("file", "news.htm", media, strings.Replace(page, "<p>", "<p id='caption'>", 1)),
		part("file", "news.htm", media, strings.TrimSuffix(page, "</html>\n")),
	} {
		g := test(ct, piece)
		if g.Resolution&secvec.HTTPResolvedMetadata != 0 {
			t.Errorf("unverified part %d received page resolution", i)
		}
	}
	short := part("report", "news.html", media, "ok")
	other := part("note", "notes.txt", media, page)
	for i, items := range [][][]byte{{short, other}, {other, short}} {
		g := test(ct, items...)
		if !g.Alert || g.Resolution&secvec.HTTPResolvedMetadata != 0 {
			t.Errorf("sibling supplied role %d", i)
		}
	}
	g := test("application/x-www-form-urlencoded", part("file", "news.htm", media, page))
	if !g.Incomplete || g.Resolution&secvec.HTTPResolvedMetadata != 0 || !g.Alert && !g.Review {
		t.Errorf("incorrect media was cleared")
	}
}
