package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

func TestResponseProjectionSchema(t *testing.T) {
	f := new(responseColumnTest)
	f.init(t)
	long := strings.Repeat("M", 32)
	var repeated []string
	for i := 0; i < 16; i++ {
		repeated = append(repeated, "Month")
	}
	for _, tc := range []struct {
		content, body, token string
		keys                 []string
	}{
		{"text/plain", " \t{ \"Year\": 2026, \"Day\": \"May\", \"Day\": 1, \"\":true }", "RT:json", []string{"Year", "Day", "Day", ""}},
		{"application/json", "\"Date\" \r\n : 25, \"über\":1, \"日历\":2", "RT:json", []string{"Date", "über", "日历"}},
		{"", "[{\"Month\\\"Day\":\"May\",\"Year\\u0041\":2,\"M\xc3\":1}]", "RT:json", []string{"Month\\\"Day", "Year\\u0041", "M\xc3"}},
		{"", "{\"" + long + "X\":1,\"" + long + "\":2,\"Day\":3}", "RT:json", []string{long, "Day"}},
		{"", "{" + strings.Repeat("\"Month\":1,", 16) + "\"Day\":2}", "RT:json", repeated},
		{"", "{\"Year\":1,\"Month\":\"May\",\"Day", "RT:json", []string{"Year", "Month"}},
		{"text/html", "{\"Year\":2026}", "RT:html", nil},
		{"application/json", " \r\n<!DOCTYPE html> \"Year\": 2026", "RT:html", nil},
		{"application/json", "   " + strings.Repeat("x", 251) + "<BoDy> \"Day\":1", "RT:html", nil},
		{"application/json", "   " + strings.Repeat("x", 252) + "<BoDy> \"Day\":1", "RT:json", []string{"Day"}},
		{"application/json", "{\"Day\":1,\"title\":\"<heaD>Calendar\"}", "RT:html", nil},
		{"", "  <HTml lang=\"zh\">", "RT:html", nil},
		{"", "day: \"Month\": 2", "", nil},
		{"", "\v{\"Day\":2}", "", nil},
		{"", "{" + strings.Repeat(" ", 4089) + "\"Day\":1}", "RT:json", []string{"Day"}},
		{"", "{" + strings.Repeat(" ", 4090) + "\"Day\":1}", "RT:json", nil},
	} {
		var hb [40]float32
		var got httpTokenSketch
		got.addStr("M:GET")
		want := got
		var expected [40]float32
		switch tc.token {
		case "RT:json":
			expected[Dim2xHTTPRespIsJSON-88] = 1
		case "RT:html":
			expected[Dim2xHTTPRespIsHTML-88] = 1
		}
		if tc.token != "" {
			want.addStr(tc.token)
		}
		for _, name := range tc.keys {
			want.addPrefixStr("RK:", strings.ToLower(name))
		}
		f.stats = HTTPScanStats{ProtocolCalls: 1, ProtocolRegions: 3, ProtocolBytes: 17}
		f.measure([]byte(tc.body), responseMedia(tc.content), &hb, &got)
		wantStats := HTTPScanStats{ProtocolCalls: 2, ProtocolRegions: 4, ProtocolBytes: 17 + min(len(tc.body), 4096)}
		if got != want || hb != expected || f.stats != wantStats {
			t.Fatalf("%q size=%d head=%q: got %v %v %+v, want %v %v %+v", tc.content, len(tc.body), tc.body[:min(32, len(tc.body))], hb, got, f.stats, expected, want, wantStats)
		}
	}
}

func TestResponseProjectionLines(t *testing.T) {
	f := new(responseColumnTest)
	f.init(t)
	const rows = "a,b,c\n1,2,3\n4,5,6"
	const times = "09:10:11:12:13:14\n"
	for _, tc := range []struct {
		body, content string
		dump, echo    float32
	}{
		{rows, "", 0.22, 0},
		{rows + "\n", "", 0.88, 0},
		{strings.ReplaceAll(rows+"\n", "\n", "\r\n"), "", 0.88, 0},
		{strings.Repeat("header\n", 13) + rows + "\n", "", 0.88, 0},
		{strings.Repeat("header\n", 14) + rows + "\n", "", 0.22, 0},
		{"first,second,third}\n1,2,3\n4,5,6\n", "", 0.22, 0},
		{strings.Repeat("note\n", 17) + strings.Repeat(times, 3), "", 0.22, 0.45},
		{"a,b,c\n", "text/csv", 0.92, 0},
		{strings.Repeat("x", 4096) + rows + "\n", "", 0.22, 0},
	} {
		var hb [40]float32
		hb[Dim2xHTTPRespAmpDump-88] = 0.22
		hb[Dim2xHTTPEchoCmd-88] = 0.12
		var k httpTokenSketch
		f.measure([]byte(tc.body), responseMedia(tc.content), &hb, &k)
		if hb[Dim2xHTTPRespAmpDump-88] != tc.dump || hb[Dim2xHTTPEchoCmd-88] != tc.echo || k != (httpTokenSketch{}) {
			t.Fatalf("size=%d: %v %v", len(tc.body), hb, k)
		}
	}
	for _, s := range []string{"", " \r\n\t", strings.Repeat(" ", 4096) + "calendar"} {
		var hb [40]float32
		hb[Dim2xHTTPEchoCmd-88] = 0.5
		var k httpTokenSketch
		k.addStr("S:2")
		want, wantKeys, stats := hb, k, f.stats
		f.measure([]byte(s), responseMedia("application/json"), &hb, &k)
		if hb != want || k != wantKeys || f.stats != stats {
			t.Fatal("empty sample changed prior results")
		}
	}
}

func TestResponseProjectionStorage(t *testing.T) {
	f := new(responseColumnTest)
	f.init(t)
	m := plans.ProjectEntity(plans.ResponseHead(), nil, plans.DeclaredMedia(""))
	for _, s := range []string{"{\"Month\":\"May\",\"Übersicht\":\"Notiz\"}", "  <head>calendar</head>", strings.Repeat("a,b,c\n", 84), strings.Repeat("x", 512) + "<body>"} {
		body := []byte(s)
		if n := testing.AllocsPerRun(5, func() {
			var hb [40]float32
			var k httpTokenSketch
			f.measure(body, m, &hb, &k)
		}); n != 0 {
			t.Fatalf("response size %d allocated %v times", len(body), n)
		}
	}
}

// Bind the production rules as well as the response declaration. A body
// may arrive one octet at a time, even inside a marker or quoted name.
func TestResponseProjectionPrefixes(t *testing.T) {
	hr := getRulesEngine().http()
	full, err := hr.respProg.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer full.Close()
	pieces, err := hr.respProg.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer pieces.Close()
	var stream ragel.ResponseProgramReader
	for _, text := range []string{
		" \n {\"Month\":\"May\",\"A\\\"b\":3,\"Date\":2}\r\n",
		"  <HeAd>Calendar</head><body>May</body>",
		"Month,Day,Year\nMay,5,2026\nJune,6,2026\n",
		"Calendar\nTypeError: date format\nTypeError: time format",
		"{\"Year\":1,\"Month\":\"May\\",
	} {
		var want, got [plans.ResponseKeyBudget]ragel.ResponseKey
		data := []byte(text)
		facts, err := responseColumn.Scan(data, plans.ResponseJSONClass, want[:], hr.respProg, full)
		if err != nil {
			t.Fatal(err)
		}
		if err := stream.Reset(responseColumn, plans.ResponseJSONClass, got[:], hr.respProg, pieces); err != nil {
			t.Fatal(err)
		}
		for i := 0; i <= len(data); i++ {
			if _, err := stream.FeedPrefix(data[:i:i], false); err != nil {
				t.Fatal(err)
			}
		}
		f, err := stream.FeedPrefix(data, true)
		if err != nil || f != facts || got != want || full.Reg(hr.firstHTML) != pieces.Reg(hr.firstHTML) || full.HasFlag(hr.insertInto) != pieces.HasFlag(hr.insertInto) {
			t.Fatalf("body=%q: %v, %+v/%+v", text, err, f, facts)
		}
		for _, slot := range hr.respSlots {
			if pieces.Slot(slot) != full.Slot(slot) {
				t.Fatalf("body=%q slot=%d: %v/%v", text, slot, pieces.Slot(slot), full.Slot(slot))
			}
		}
	}
}

type responseColumnTest struct {
	scratch *ragel.Scratch
	stats   HTTPScanStats
}

func (r *responseColumnTest) init(t *testing.T) {
	sc, err := getRulesEngine().http().respProg.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	r.scratch = sc
	t.Cleanup(func() { sc.Close() })
}
func responseMedia(ct string) plans.EntityView {
	return plans.ProjectEntity(plans.ResponseHead(), nil, plans.DeclaredMedia(ct))
}
func (r *responseColumnTest) measure(raw []byte, m plans.EntityView, dst *[40]float32, sketch *httpTokenSketch) {
	o, err := captureResponseColumn(raw, m.Selected.ResponseClasses(), r.scratch)
	if err != nil {
		panic(err)
	}
	v := o.describe(m, sketch)
	if v.present {
		r.stats.ProtocolCalls++
		r.stats.ProtocolRegions++
		r.stats.ProtocolBytes += o.sample.End - o.sample.Start
	}
	v.project(dst)
}
