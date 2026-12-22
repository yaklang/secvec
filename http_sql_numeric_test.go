//go:build minirehs_regions

package secvec

import (
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestHTTPNumericSQLLocations(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	const value = "123 AND 72 =72"
	q := url.QueryEscape(value)
	percent := strings.ReplaceAll(q, "+", "%20")
	get := func(q, headers string) string {
		return "GET /items?" + q + " HTTP/1.1\r\nHost: catalog.invalid\r\n" + headers + "\r\n"
	}
	post := func(contentType, body string) string {
		return fmt.Sprintf("POST /items HTTP/1.1\r\nHost: catalog.invalid\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", contentType, len(body), body)
	}
	for _, tc := range []struct {
		name, raw string
		loc       ParamLocation
		track     ragel.TrackKind
	}{
		{"query", get("id="+q, ""), LocQuery, ragel.TrackDecoded},
		{"escaped", get("id="+percent, ""), LocQuery, ragel.TrackDecoded},
		{"fullwidth", get("id="+url.QueryEscape("１２３ ＡＮＤ ７２＝７２"), ""), LocQuery, ragel.TrackDecoded},
		{"nonbreaking", get("id="+url.QueryEscape("123\u00a0AND\u00a072=72"), ""), LocQuery, ragel.TrackDecoded},
		{"wide-space", get("id="+url.QueryEscape("１２３　ＡＮＤ　７２＝７２"), ""), LocQuery, ragel.TrackDecoded},
		{"dotted", get("ver="+url.QueryEscape("3.5.7 OR 12=4"), ""), LocQuery, ragel.TrackDecoded},
		{"ordinals", get("id=341+GROUP+BY+5", ""), LocQuery, ragel.TrackRaw},
		{"cookie", get("lang=en", "Cookie: lang=en; old="+value+"\r\n"), LocCookie, ragel.TrackRaw},
		{"form", post("application/x-www-form-urlencoded", "item="+q), LocBody, ragel.TrackDecoded},
		{"json", post("application/json", `{"item":"`+value+`"}`), LocBody, ragel.TrackRaw},
		{"nested", get("id="+url.QueryEscape(url.QueryEscape(url.QueryEscape(percent))), ""), LocQuery, ragel.TrackDecoded},
	} {
		r, err := d.DetectInto([]byte(tc.raw), cfg, nil, w)
		if err != nil || !r.Alert || r.Review || r.Incomplete || r.Evidence.Kind != HTTPBehaviorSQL || r.Evidence.Location != tc.loc || r.Evidence.Track != tc.track {
			t.Errorf("%s: alert=%v review=%v incomplete=%v evidence=%+v err=%v", tc.name, r.Alert, r.Review, r.Incomplete, r.Evidence, err)
		}
	}
	for _, raw := range []string{
		get("id=0001002", ""),
		get("ver=2.1.3", ""),
		get("id=71+AND&n=91%3D91", ""),
		get("id="+url.QueryEscape("Chapter 4 and 1=1"), ""),
		get("id="+url.QueryEscape("发票编号 100 and 1=1"), ""),
		get("id="+url.QueryEscape("2026 and 1=1 季报"), ""),
		get("id="+url.QueryEscape("1 and 1=1 kg"), ""),
		get("age=22", "Cookie: a=2 AND; b=7=7\r\n"),
		post("application/json", `{"item":"9 or","label":"7=7"}`),
		post("application/json", `{"item":"3 and 1=1 pm"}`),
	} {
		r, err := d.DetectInto([]byte(raw), cfg, nil, w)
		if err != nil || r.Alert || r.Evidence.Kind == HTTPBehaviorSQL {
			t.Errorf("%q: alert=%v evidence=%+v err=%v", raw, r.Alert, r.Evidence, err)
		}
	}
	cfg.Limits.MaxBytes = len(value)
	r, err := d.DetectInto([]byte(post("application/json", `{"item":"`+value+` units"}`)), cfg, nil, w)
	if err != nil || !r.Incomplete || r.Evidence.Kind == HTTPBehaviorSQL {
		t.Fatalf("truncated value incomplete=%v evidence=%+v err=%v", r.Incomplete, r.Evidence, err)
	}
}

func TestHTTPNumericDecodedField(t *testing.T) {
	for _, tc := range []struct {
		text string
		sql  bool
	}{
		{"  2 AND 1=1  ", true},
		{"\t002 AND 71=71\t", true},
		{"4 OR 55=55 IS NULL", true},
		{"4 OR 55=55 IS NOT TRUE", true},
		{"4 OR 55=55 IS NOT", false},
		{"4 OR 55=55 IS NOT TRUE today", false},
		{"4 OR 55=55 kg", false},
		{"55=55", false},
		{"4 OR\n55=55", false},
	} {
		got := matchPeeledHighCertaintyExploit([]byte(tc.text))
		if (got == HTTPBehaviorSQL) != tc.sql {
			t.Errorf("%q: expected SQL %v, got %v", tc.text, tc.sql, got)
		}
	}
}

func TestHTTPNumericPathBoundary(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path string
		sql  bool
	}{
		{"/42/**/AND/**/81=7", true},
		{"/items/5/**/union/**/select/**/51", true},
		{"/products/**/grid", false},
		{"/42/and/7=7", false},
		{"/42/**/and/**/7/7", false},
		{"/42/**/and/**/7=7.txt", false},
		{"/42/**/and?last=7%3D7", false},
	} {
		raw := []byte("GET " + tc.path + " HTTP/1.1\r\nHost: catalog.invalid\r\n\r\n")
		r, err := d.DetectInto(raw, cfg, nil, w)
		if err != nil || (r.Evidence.Kind == HTTPBehaviorSQL) != tc.sql || tc.sql && (!r.Alert || r.Incomplete || r.Evidence.Location != LocPath || r.Evidence.Track != ragel.TrackRaw) {
			t.Errorf("%q: alert=%v incomplete=%v evidence=%+v err=%v", tc.path, r.Alert, r.Incomplete, r.Evidence, err)
		}
		if tc.sql {
			short := cfg
			short.Limits.MaxBytes = len(tc.path) - 1
			gap, err := d.DetectInto(raw, short, nil, w)
			if err != nil || !gap.Incomplete || gap.Evidence.Kind == HTTPBehaviorSQL {
				t.Errorf("%q: truncated path evidence=%+v incomplete=%v err=%v", tc.path, gap.Evidence, gap.Incomplete, err)
			}
		}
	}
}

func TestHTTPQualifiedCaptions(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, caption := range []string{"说明：1 AND 1=1 会被拦截", "日志：SELECT id FROM orders 耗时 12ms", "示例：SELECT * FROM orders WHERE id=1", "见文档 javascript: 伪协议说明", "HTML 转义：&lt;script&gt;", "msg: user<script> 标签被转义"} {
		q := url.QueryEscape(caption)
		one := fmt.Sprintf("GET /description?item=%s HTTP/1.1\r\nHost: catalog.invalid\r\n\r\n", q)
		body := `{"customer":"` + caption + `"}`
		post := fmt.Sprintf("POST /description HTTP/1.1\r\nHost: catalog.invalid\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		for i, wire := range []string{one, post, strings.Replace(one, " HTTP/", "&second=9+AND+41%3D42 HTTP/", 1)} {
			r, err := d.DetectInto([]byte(wire), cfg, nil, w)
			if err != nil || r.Alert != (i == 2) || r.Incomplete {
				t.Errorf("%q variant=%d alert=%v review=%v evidence=%+v err=%v", caption, i, r.Alert, r.Review, r.Evidence, err)
			}
		}
	}
}
