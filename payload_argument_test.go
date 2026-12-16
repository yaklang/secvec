package secvec

import (
	"bytes"
	"net/url"
	"strings"
	"testing"
)

func TestArgumentAssignment(t *testing.T) {
	const cmd = "`python3 -c 'print(2)'`"
	const out = "print%20total%28%22blue-2%22%29%3B"
	const enc = "%60python3%20-c%20%27print%282%29%27%60"
	for _, tc := range []struct {
		pre, fragment, post, want string
		decoded                   bool
	}{
		{"arg=", cmd, "", ClassCMDi, false},
		{"arg_2=10.1.2.3", cmd, "x", ClassCMDi, false},
		{"", cmd, "_part", ClassCMDi, false},
		{"a=1&arg=", enc, "&page=1", ClassCMDi, true},
		{"/tools/total?calc=", out, "", ClassCodeWebShell, true},
		{"/ui?q=blue&color-name=", out, "&limit=2", ClassCodeWebShell, true},
		{"/net/check?host=", "|pwd", "", ClassCMDi, false},
		{"/test?Host=", "|uname", "", ClassCMDi, false},
		{"/test?ip_address=", "|pwd", "", ClassCMDi, false},
		{"/net?x=3&HostName=", "%7Cuname", "&k=3", ClassCMDi, true},
		{"/check?ip=", "|dir", "&next=1", ClassCMDi, false},
		{"/net/check?host=", "pwd", "", "", false},
		{"/net/check?host=", "|blue", "", "", false},
		{"/net/check?host=", "test|pwd", "", "", false},
		{"/net/check?host=", "|pwd2", "", "", false},
		{"/net/check?host=", "|pwd", ".test", "", false},
		{"/net/check?search=", "|pwd", "", "", false},
		{"/net/check?user-host=", "|pwd", "", "", false},
		{"host=", "%7Cwhoami", "", "", false},
		{"/net/check#?host=", "|pwd", "", "", false},
		{"/net/check?url=?host=", "|pwd", "", "", false},
		{"/net/check%3Fhost=", "%7Cpwd", "", "", false},
		{"/net/check?txt=x%26host=", "%7Cpwd", "", "", false},
		{"/net/check?host%3D", "%7Cpwd", "", "", false},
		{"/net/check?host=", "%7Cpwd", "%26note=1", "", false},
		{"", cmd, "", "", false},
		{"", cmd, ".", "", false},
		{"", cmd, " followed by prose", "", false},
		{"Title ", cmd, ".md", "", false},
		{"desc=example ", cmd, "", "", false},
		{"arg=", "`ruby -r 'puts(2)'`", "", "", false},
		{"arg=", "`ruby -e 'puts(2)`", "", "", false},
		{"arg=", "`ruby -e 'puts(2)'", "", "", false},
		{"arg=", "`ruby -e ''`", "", "", false},
		{"arg=", cmd, " example", "", false},
		{"arg%3D", enc, "", "", false},
		{"note=part%26q=", enc, "", "", false},
		{"note=part&=", enc, "", "", false},
		{"note=part&1temp=", enc, "", "", false},
		{strings.Repeat("n", 41) + "=", cmd, "", "", false},
		{"arg=", "`python3 -c 'print(" + strings.Repeat("a.", 65) + "x)'`", "", "", false},
		{"arg=", "`python3 -c 'print(" + strings.Repeat("a", 250) + ")'`", "", "", false},
		{"calc=", out, "", "", false},
		{"/calc?input=", out, " appended", "", false},
		{"/calc?input=", "print total(\"blue-2\");", "", "", false},
		{"/calc%3Finput=", out, "", "", false},
		{"/calc?input=", out, "%26q=5", "", false},
		{"/calc?input=", out[:len(out)-3], "", "", false},
		{"/calc?input=", strings.Replace(out, "%22", "%27", 1), "", "", false},
		{"/calc?input=", strings.Replace(out, "-", "%00", 1), "", "", false},
		{"/calc?input=", strings.Replace(out, "-", "&n=", 1), "", "", false},
		{"/calc?input=", out, "\x00", "", false},
		{"/calc?x=7&", out, "", "", false},
	} {
		s := newPayloadStream([]byte(tc.pre + tc.fragment + tc.post))
		if !s.next() {
			t.Fatal(s.err)
		}
		var d PayloadDetection
		if got := s.argumentWitness(&d); got != (tc.want != "") || got != d.Alert {
			t.Errorf("%q: got %v want family %q", s.raw, got, tc.want)
		} else if got {
			a := d.Evidence
			if !a.Localized || d.Review || a.Decoded != tc.decoded || d.Family != tc.want || d.Source != PayloadFromBehavior || a.ByteStart != len(tc.pre) || a.ByteEnd != len(tc.pre)+len(tc.fragment) {
				t.Errorf("invalid evidence for %q: %v", s.raw, a)
			}
			veto := PayloadDetection{Prediction: Prediction{AllowlistVetoed: true}}
			sentinel := PayloadDetection{Alert: true, Family: ClassXSS}
			if s.argumentWitness(&veto) || s.argumentWitness(&sentinel) || sentinel.Family != ClassXSS {
				t.Fatal("overrode an existing decision")
			}
			s.sum.inCodeFence = true
			if s.argumentWitness(&PayloadDetection{}) {
				t.Fatal("promoted a fenced example")
			}
		}
		s.close()
	}
}

func FuzzArgumentWitness(f *testing.F) {
	f.Add([]byte("/network?host=%7Cpwd&tab=1"))
	for _, b := range []string{"value=`ruby -e 'puts(1)'`", "a=0&arg=%60python%20-c%20%27print%281%29%27%60", "/render?x=print%20count%28%22blue-2%22%29%3B&k=0", "show `ruby -e 'puts(2)'`"} {
		f.Add([]byte(b))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) == 0 || len(b) > 800 {
			return
		}
		s := newPayloadStream(b)
		defer s.close()
		if !s.next() {
			return
		}
		var d PayloadDetection
		if !s.argumentWitness(&d) {
			return
		}
		a := d.Evidence
		if a.ByteStart < 0 || a.ByteStart >= a.ByteEnd || a.ByteEnd > len(b) || !a.Localized || !d.Alert || d.Review || d.Source != PayloadFromBehavior {
			t.Fatal("unmapped decision")
		}
		text := b[a.ByteStart:a.ByteEnd]
		if a.Decoded {
			if v, err := url.PathUnescape(string(text)); err == nil && s.ws.sc.Stats.HexUniEsc == 0 && s.ws.sc.Stats.HTMLEntCount == 0 && s.ws.sc.Stats.Backslashes == 0 {
				text = []byte(v)
			} else {
				return
			}
		}
		switch d.Family {
		case ClassCMDi:
			if a.DominantChain == "address_pipeline" {
				if a.ByteStart < 2 || b[a.ByteStart-1] != '=' || b[0] != '/' ||
					len(text) < 3 || text[0] != '|' || a.ByteEnd < len(b) && b[a.ByteEnd] != '&' {
					t.Fatal("unbound address field")
				}
				return
			}
			if len(text) < 2 || text[0] != '`' || text[len(text)-1] != '`' || bytes.Count(text, []byte("`")) != 2 {
				t.Fatal("unbound command")
			}
		case ClassCodeWebShell:
			if !a.Decoded || !bytes.HasSuffix(text, []byte(");")) || !bytes.Contains(text, []byte("(")) {
				t.Fatal("unbound call")
			}
		default:
			t.Fatal("unexpected family")
		}
	})
}
