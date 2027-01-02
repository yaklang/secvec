//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"strings"
	"testing"
)

func TestEncodedLabels(t *testing.T) {
	f, cfg, w := screenWorker(t)
	list := labelWire(testQuotedList)
	record := labelWire(testLabelRecord)
	for _, mode := range []secvec.HTTPStructureOptions{{}, {Mode: secvec.HTTPStructureSelected}, {Mode: secvec.HTTPStructureAdaptive},
		{Mode: secvec.HTTPStructureAll}, {Mode: secvec.HTTPStructureAll, MaxFields: 1, MaxBytes: 10},
		{Mode: secvec.HTTPStructureAll, Track: ragel.SyntaxOptions{Languages: ragel.SyntaxJSON, MaxFieldEdits: 1}},
		{Mode: secvec.HTTPStructureAll, Track: ragel.SyntaxOptions{Languages: ragel.SyntaxAll, MaxFieldEdits: 512}},
		{Mode: secvec.HTTPStructureAll, Track: ragel.SyntaxOptions{Languages: ragel.SyntaxSQL, MaxTokens: 2}}, {}} {
		if err := w.SetStructureOptions(mode); err != nil {
			t.Fatal(err)
		}
		run := func(target, cookie string) secvec.HTTPFilterResult {
			t.Helper()
			headers := "Host: example.test\r\n"
			if cookie != "" {
				headers += "Cookie: " + cookie + "\r\n"
			}
			r, err := f.ScreenInto([]byte("GET /catalog?"+target+" HTTP/1.1\r\n"+headers+"\r\n"), cfg, nil, w)
			if err != nil {
				t.Fatal(err)
			}
			return r
		}
		for i, q := range [][2]string{{"set=" + list, ""}, {"view=short", "recent=" + record}} {
			r := run(q[0], q[1])
			if r.Alert || r.Review || r.Incomplete || r.Resolution != secvec.HTTPResolvedMetadata || !r.BaseAlert ||
				(i == 0) != (r.Signals == secvec.HTTPEncodedPath) || r.Attribution.Source != "" {
				t.Errorf("case %d mode %d resolution %d base=%t alert=%t review=%t flags=%x", i, mode.Mode, r.Resolution, r.BaseAlert, r.Alert, r.Review, r.Signals)
			}
		}
		for i, q := range [][2]string{
			{"set=" + list + "&set=a", ""},
			{"set=" + list + "&other=%00", ""},
			{"other=%00&set=" + list, ""},
			{"set=" + list + "&other=" + list, ""},
			{"set=" + list + "%20", ""},
			{"set=" + list[:len(list)-3], ""},
			{"target=" + list, ""},
			{"set=" + list, "recent=" + record},
			{"a=1", "recent=" + record + "; recent=new"},
			{"other=%00", "recent=" + record},
			{"a=1", "recent=" + record + "%00"},
			{"a=1", "recent=" + strings.Replace(record, "title", "code", 1)},
		} {
			r := run(q[0], q[1])
			if r.Resolution != 0 || (!r.Alert && !r.Review) {
				t.Errorf("case %d mode %d unaccounted evidence resolution=%d flags=%x", i, mode.Mode, r.Resolution, r.Signals)
			}
		}
	}
}
