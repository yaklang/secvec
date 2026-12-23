package secvec

import "testing"

func TestCommandBoundaryProof(t *testing.T) {
	for _, gap := range []string{"\b", "\f", "\u0085", "\u2028", "\u2029"} {
		if !interruptedOperation([]byte("192.0.2.4" + gap + "pwd")) {
			t.Errorf("lost control %q", gap)
		}
		for _, v := range []string{"192.0.2.4" + gap + "field", "item" + gap + "pwd", "192.0.2.400" + gap + "pwd", "192.0.2.4" + gap + "pwd more"} {
			if interruptedOperation([]byte(v)) {
				t.Errorf("promoted %q", v)
			}
		}
	}
	for _, v := range []string{
		"host=192.0.2.5%E2%80%A9pwd", "ping -c 3 192.0.2.5 && pwd", "ping -c3 192.0.2.5;pwd",
		"nslookup host.example.invalid && pwd", "$'\\x70\\x77\\x64'", "$'\\160\\167\\144'",
	} {
		if !interruptedOperation([]byte(v)) {
			t.Errorf("missing %q", v)
		}
	}
	for _, v := range []string{
		"item=192.0.2.5%E2%80%A9pwd", "ip=192.0.2.1%85", "192.0.2.1 pwd", "192.0.2.1, pwd",
		"ping -c 3 192.0.2.50", "ping 999.0.1.2;pwd", "ping -c example.invalid && pwd", "ping -c3 192.0.2.5; pwd text",
		"ping 192.0.2.5 && label", "note about ping 192.0.2.5;pwd", "foo 192.0.2.5;pwd",
		"$'\\160\\x77\\144'", "$'\\160\\167\\14'", "$'\\160\\167\\777'", "$'\\x70\\x77\\x64' more",
		"$'plain'", "$'\\x61\\x62\\x63'", "$'\\x70\\x77\\x64", "$'\\x70\\x77\\x00\\x64'",
		";find . -name '*.conf'", ";find / -name '*.txt'", ">/dev/null | cat /opt/report.txt",
	} {
		if interruptedOperation([]byte(v)) {
			t.Errorf("accepted %q", v)
		}
	}
}

func TestGlyphExpansionStaysInWord(t *testing.T) {
	for v, want := range map[string]string{"ﬁle": "file", "ofﬁce": "office", "oﬃce": "office", "ﬂag": "flag", "Ｌａｂｅｌ": "Label"} {
		var b [maxNumericView]byte
		if n := foldScalarSyntax([]byte(v), &b, false); string(b[:n]) != want {
			t.Errorf("%s -> %q", v, b[:n])
		}
	}
}
