package secvec

import (
	"strings"
	"testing"
)

func TestRequestRecordRanges(t *testing.T) {
	for _, nl := range []string{"\r\n", "\n"} {
		for _, proto := range []string{" HTTP/1.1", " HTTP/2", ""} {
			for _, v := range []string{"13 AND 82>94", "13+AND+82%3E94", "13 ＡＮＤ 82＞94"} {
				s := "GET /report?title=夏季&k=" + v + "&lang=zh" + proto + nl + "Host: shop.example" + nl + nl
				r := requestRecordProof([]byte(s))
				if r.family != ClassSQLi || r.decoded != (v != "13 AND 82>94") || s[r.start:r.end] != v {
					t.Errorf("wrong match %+v on %q", r, s)
				}
			}
		}
	}
}

func TestRequestRecordIsolation(t *testing.T) {
	const head = "GET /?q="
	const tail = " HTTP/1.1\r\nHost: shop.example\r\n\r\n"
	const data = "20 AND 38>19"
	for _, s := range []string{
		head + "20 AND&next=38>19" + tail,
		head + "20 AND" + tail + "38>19",
		head + "20 AND\r\nHost: shop.example\r\nX-Note: 38>19\r\n",
		head + "20 AND 38>19%GG" + tail,
		head + "20 AND 38>19 units" + tail,
		head + "38>19" + tail, head + "20" + tail,
		head + data + " HTTP/1.1\r\n",
		head + data + " HTTP/1.1\r\nHost: shop.example\r\nHost: shop.example\r\n",
		"Log: " + head + data + tail, head + data + tail + strings.Repeat("x", maxProofBytes),
		"POST / HTTP/1.1\r\nHost: shop.example\r\nContent-Type: text/plain\r\n\r\nq=" + data,
	} {
		if r := requestRecordProof([]byte(s)); r.family != "" {
			t.Errorf("combined unrelated fields or incomplete excerpt: %+v", r)
		}
	}
	post := "POST / HTTP/1.1\r\nHost: shop.example\r\nContent-Type: application/x-www-form-urlencoded; charset=utf-8\r\n\r\nq=" + data
	if r := requestRecordProof([]byte(post)); r.family != ClassSQLi || post[r.start:r.end] != data {
		t.Errorf("body range %+v", r)
	}
}

func TestNestedRequestValueOwnership(t *testing.T) {
	const head = "GET /view?field="
	const tail = "&format=full HTTP/1.1\r\nHost: logs.example\r\n\r\n"
	for _, tc := range []struct {
		arg, family string
		decoded     bool
	}{
		{"192.0.2.8\u2028hostname", ClassCMDi, false},
		{"192.0.2.8%E2%80%A8hostname", ClassCMDi, true},
		{"pwsh+-Command+Get-Location", ClassCMDi, true},
		{"%3Cbase%20href=%27https://assets.example.invalid/%27%3E", ClassXSS, true},
		{"192.0.2.8\u2028label", "", false},
		{"192.0.2.8&label=hostname", "", false},
		{"192.0.2.8%E2%80&label=%A8hostname", "", false},
		{"pwsh+-Command&arg=Get-Location", "", false},
		{"pwsh+-Command+Get-Location+draft", "", false},
		{"%3Cbase&other=href=%27https://assets.example.invalid/%27%3E", "", false},
		{"data:text/html;base64,SGVsbG8sIHdvcmxkIQ==", "", false},
		{"%20%20%20%20", "", false},
	} {
		in := head + tc.arg + tail
		got := requestRecordProof([]byte(in))
		if got.family != tc.family || got.decoded != tc.decoded || got.family != "" && in[got.start:got.end] != tc.arg {
			t.Errorf("wrong typed argument %q got %+v", tc.arg, got)
		}
	}
}

func TestRecordPredicateMemberRange(t *testing.T) {
	const post = "POST /notes HTTP/1.1\r\nHost: shop.example\r\nContent-Type: application/json; charset=utf-8\r\n\r\n"
	for _, tc := range []struct {
		value   string
		decoded bool
	}{
		{"22 AND 41>32", false}, {"22 ＡＮＤ 41＞32", true},
		{`22 \u0041ND 41\u003e32`, true}, {"sku' OR 25=26 AND 4<=9--", false},
	} {
		v := tc.value
		doc := post + `  {"title":"报价","rows":[{"note":"ok"},{"filter":"` + v + `"}]} `
		r := requestRecordProof([]byte(doc))
		if r.family != ClassSQLi || r.decoded != tc.decoded || doc[r.start:r.end] != v {
			t.Errorf("reported %+v for %q", r, v)
		}
	}
	for _, v := range []string{
		`{"left":"22 AND","right":"41>32"}`, `{"x":["22 AND","41>32"]}`,
		`{"22 AND 41>32":"title"}`, `{"v":"22+AND+41%3E32"}`,
		`{"v":"22 AND 41>32 units"}`, `{"v":"22 AND 41>32"`, `{"v":"22 AND 41>32"} more`,
		`{"v":"22 \u04ND 41>32"}`, `{"v":"22 \\u0041ND 41>32"}`, `{"v":"22 AND 41>32","x":}`,
	} {
		if r := requestRecordProof([]byte(post + v)); r.family != "" {
			t.Errorf("combined or incomplete JSON operands: %+v for %q", r, v)
		}
	}
}
