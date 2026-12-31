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
		contractBehavior(t, []byte(tc.pre+tc.fragment+tc.post), func(s *contractInterval) {
			d := s.candidate(PayloadDetection{})
			if got := (d.Source == PayloadFromBehavior); got != (tc.want != "") || got != d.Alert {
				t.Errorf("%q: got %v want family %q", tc.pre+tc.fragment+tc.post, got, tc.want)
			} else if got {
				a := d.Evidence
				if !a.Localized || d.Review || a.Decoded != tc.decoded || d.Family != tc.want || d.Source != PayloadFromBehavior || a.ByteStart != len(tc.pre) || a.ByteEnd != len(tc.pre)+len(tc.fragment) {
					t.Errorf("invalid evidence for %q: %v", tc.pre+tc.fragment+tc.post, a)
				}
				veto := PayloadDetection{Prediction: Prediction{AllowlistVetoed: true}}
				sentinel := PayloadDetection{Alert: true, Family: ClassXSS}
				if s.candidate(veto).Alert || s.candidate(sentinel).Alert || s.z.best.Family != ClassXSS {
					t.Fatal("overrode an existing decision")
				}
				s.z.seed.sum.inCodeFence = true
				if s.candidate(PayloadDetection{}).Alert {
					t.Fatal("promoted a fenced example")
				}
			}

		})
	}
}

func TestFileTransition(t *testing.T) {
	const from = "assetFileSource=blue.webp"
	const action = "assetFileOperation=rename%7Cblue.jsp"
	for _, tc := range []struct {
		fields         string
		match, decoded bool
	}{
		{from + "&" + action, true, true},
		{action + "&lang=en&" + from, true, true},
		{"banner_file_original=hero.jpg&banner_file_action=rename|hero.aspx", true, false},
		{"fileOld=24.gif&fileAction=rename%7c24.php", true, true},
		{from + "&" + strings.Replace(action, "blue", "Blue", 1), false, false},
		{from + "&" + strings.Replace(action, "asset", "avatar", 1), false, false},
		{from + "&" + strings.Replace(action, ".jsp", ".txt", 1), false, false},
		{from + "&" + strings.Replace(action, "rename", "preview", 1), false, false},
		{strings.Replace(from, ".webp", ".jsp", 1) + "&" + action, false, false},
		{"profileOld=24.jpg&profileAction=rename|24.php", false, false},
		{"old=24.jpg&action=rename|24.php", false, false},
		{from + "%26" + action, false, false},
		{from + "&" + action + "%26x=2", false, false},
		{from + "&" + action + ".txt", false, false},
		{from + "&" + strings.Replace(action, "%7C", "%257C", 1), false, false},
		{from + "&" + action + "&" + from, false, false},
		{from + "&" + action + "&assetFileOperation=cancel", false, false},
		{from + "&" + action + "&assetFileSource=blue.jpg", false, false},
		{"note=" + from + "&" + action, false, false},
		{"prose " + from + "&" + action, false, false},
	} {
		const prefix, tail = "id=3&", "&theme=dark"
		contractBehavior(t, []byte(prefix+tc.fields+tail), func(s *contractInterval) {
			d := s.candidate(PayloadDetection{})
			ok := d.Source == PayloadFromBehavior
			ev := d.Evidence
			if ok != tc.match || ok && (!d.Alert || d.Review || d.Family != ClassCodeWebShell ||
				!ev.Localized || ev.DominantChain != "file_type_transition" || ev.Decoded != tc.decoded ||
				ev.ByteStart != len(prefix) || ev.ByteEnd != len(prefix)+len(tc.fields)) {
				t.Errorf("match=%v evidence=%v on %q", ok, ev, tc.fields)
			}

		})
	}
}

func FuzzArgumentWitness(f *testing.F) {
	f.Add([]byte("/network?host=%7Cpwd&tab=1"))
	f.Add([]byte("assetFileOld=A.gif&assetFileAction=rename%7CA.aspx"))
	for _, b := range []string{"value=`ruby -e 'puts(1)'`", "a=0&arg=%60python%20-c%20%27print%281%29%27%60", "/render?x=print%20count%28%22blue-2%22%29%3B&k=0", "show `ruby -e 'puts(2)'`"} {
		f.Add([]byte(b))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) == 0 || len(b) > 800 {
			return
		}
		contractBehavior(t, b, func(s *contractInterval) {
			d := s.candidate(PayloadDetection{})
			if d.Source != PayloadFromBehavior {
				return
			}
			a := d.Evidence
			if a.ByteStart < 0 || a.ByteStart >= a.ByteEnd || a.ByteEnd > len(b) || !a.Localized || !d.Alert || d.Review || d.Source != PayloadFromBehavior {
				t.Fatal("unmapped decision")
			}
			text := b[a.ByteStart:a.ByteEnd]
			if a.Decoded {
				if v, err := url.PathUnescape(string(text)); err == nil && s.z.stats.HexUniEsc == 0 && s.z.stats.HTMLEntCount == 0 && s.z.stats.Backslashes == 0 {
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
				if a.DominantChain == "file_type_transition" {
					if !bytes.Contains(text, []byte("&")) || bytes.Count(text, []byte("=")) < 2 || !bytes.Contains(text, []byte("|")) {
						t.Fatal("unbound file transition")
					}
					return
				}
				if !a.Decoded || !bytes.HasSuffix(text, []byte(");")) || !bytes.Contains(text, []byte("(")) {
					t.Fatal("unbound call")
				}
			default:
				t.Fatal("unexpected family")
			}

		})
	})
}
