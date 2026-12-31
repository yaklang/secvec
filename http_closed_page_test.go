//go:build minirehs_regions

package secvec

import (
	"encoding/json"
	"fmt"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"net/url"
	"strings"
	"testing"
)

const libraryPage = "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Library</title></head><body><h1>Updates</h1><p>New books.</p></body></html>"
const localPage = "<html><head><title>门户</title><link rel='stylesheet' href='/base/site.css'></head><body><header><h1>新闻</h1></header><main><p>开放时间。</p><a href='/news'>信息</a></main><footer>今日</footer></body></html>"

const newsPage = "<!doctype html><html lang='zh'><head><meta charset='UTF-8'><title>图书馆公告</title></head><body><p>借阅时间：周一、周三；闭馆前请归还。</p></body></html>"
const noteHeader = "Content-Type: text/html; charset=utf-8\r\n\r\n"
const listPage = "<html lang='en'><head><meta name='viewport' content='width=device-width, initial-scale=1'><title>Town | Events</title></head><body><header><a href='/'>Home</a></header><main><h2>Today</h2><p>Morning.</p><ul><li>Drawing</li><li>Stories</li></ul></main><footer><p>Visit again</p></footer></body></html>"

func closedPageFrames(t *testing.T, text string) []string {
	t.Helper()
	encoded, err := json.Marshal(map[string]string{"note": text})
	if err != nil {
		t.Fatal(err)
	}
	q := "note=" + url.QueryEscape(text)
	post := func(media, body string) string {
		return fmt.Sprintf("POST /preview HTTP/1.1\r\nHost: demo.invalid\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", media, len(body), body)
	}
	return []string{"GET /preview?" + q + " HTTP/1.1\r\nHost: demo.invalid\r\n\r\n", post("application/x-www-form-urlencoded", q), post("application/json", string(encoded)), post("text/html; charset=utf-8", text)}
}

func TestCommittedClosedPageDecisions(t *testing.T) {
	d, e := DefaultHTTPDetector()
	if e != nil {
		t.Fatal(e)
	}
	cfg, e := DefaultHTTPScreenConfig()
	if e != nil {
		t.Fatal(e)
	}
	var w HTTPRegionWorkspace
	defer w.Close()
	w.SetFramingOptions(HTTPFramingOptions{WireMessage: true})
	for n, page := range []string{libraryPage, localPage, newsPage, listPage, noteHeader + newsPage, noteHeader + libraryPage} {
		for j, wire := range closedPageFrames(t, page) {
			r, e := d.DetectInto([]byte(wire), cfg, nil, &w)
			if e != nil || r.Alert || r.Incomplete {
				t.Errorf("page=%d lane=%d got alert=%v source=%s resolution=%x issues=%x review=%v err=%v", n, j, r.Alert, r.Attribution.Source, r.Resolution, r.Regions.CoverageIssues(), r.Review, e)
			}
		}
	}
}

func TestClosedPagesAreCompleteAndLocal(t *testing.T) {
	var s FieldSession
	for id, text := range []string{libraryPage, localPage, newsPage, listPage, noteHeader + newsPage, noteHeader + libraryPage,
		noteHeader + libraryPage + "after", noteHeader + noteHeader + libraryPage,
		"X-Extra: text\r\n" + noteHeader + libraryPage,
		strings.Replace(noteHeader, "\r\n", "\r\nX-Extra: text\r\n", 1) + libraryPage,
		strings.Replace(noteHeader, "utf-8", "utf-7", 1) + libraryPage,
		strings.Replace(noteHeader+libraryPage, "<body>", "<body onload='open()'>", 1),
		noteHeader + "remark" + libraryPage,
		libraryPage + "after", libraryPage + "\r", libraryPage + libraryPage,
		strings.Replace(libraryPage, "</body>", "", 1),
		strings.Replace(libraryPage, "<p>", "<p id='notice'>", 1),
		strings.Replace(localPage, "'/news'", "'//else.invalid/'", 1),
		strings.Replace(localPage, "<main>", "<main><!-- x -->", 1),
		strings.Replace(newsPage, "时间", "时\x1e间", 1),
		strings.Replace(listPage, "Stories", "&lt;Book&gt;", 1),
		strings.Replace(listPage, "initial-scale=1", "initial-scale=1,extra", 1),
		strings.Replace(libraryPage, "<h1>", "<h1 onload='open()'>", 1),
	} {
		for lane, wire := range closedPageFrames(t, text) {
			var first ragel.ValueForms
			for _, step := range []int{len(wire), 1, 7} {
				var f ragel.ValueForms
				if e := s.ResetHTTP(plans.FlowRequest, 0, func(r FieldResult) {
					if r.Signals.Page.Committed {
						if f.Committed {
							t.Fatal("duplicate proof")
						}
						f = r.Signals.Page
					}
				}); e != nil {
					t.Fatal(e)
				}
				b := []byte(wire)
				for len(b) != 0 {
					k := min(step, len(b))
					if n, e := s.Feed(b[:k], k == len(b)); e != nil || n != k {
						t.Fatal(n, e)
					}
					clear(b[:k])
					b = b[k:]
				}
				if step == len(wire) {
					first = f
				}
				if !f.Committed || (id < 6) != (f.Status == 0 && f.Forms|f.Alternate != 0) || f != first || f.Width != len(text) || f.Advanced != len(text) {
					t.Errorf("case=%d lane=%d step=%d result=%+v first=%+v", id, lane, step, f, first)
					break
				}
			}
		}
	}
}

func TestStaticPageCannotExplainSibling(t *testing.T) {
	d, e := DefaultHTTPDetector()
	if e != nil {
		t.Fatal(e)
	}
	cfg, e := DefaultHTTPScreenConfig()
	if e != nil {
		t.Fatal(e)
	}
	var w HTTPRegionWorkspace
	defer w.Close()
	w.SetFramingOptions(HTTPFramingOptions{WireMessage: true})
	const distinct = "amount=42%27+OR+6%2B5%3D11--"
	for _, fields := range []string{distinct, "note=" + url.QueryEscape(newsPage) + "&" + distinct, distinct + "&note=" + url.QueryEscape(newsPage)} {
		wire := "GET /preview?" + fields + " HTTP/1.1\r\nHost: demo.invalid\r\n\r\n"
		got, e := d.DetectInto([]byte(wire), cfg, nil, &w)
		if e != nil || !got.Alert || got.Resolution != 0 {
			t.Errorf("lost independent finding, resolution=%d alert=%t err=%v", got.Resolution, got.Alert, e)
		}
	}
}
