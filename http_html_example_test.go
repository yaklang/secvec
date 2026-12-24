//go:build minirehs_regions

package secvec

import (
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"testing"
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
		if err != nil || got.Resolution&HTTPResolvedMetadata != 0 {
			t.Errorf("case %d received resolution %d err %v", i, got.Resolution, err)
		}
	}
}
