//go:build secvec_accuracy_wip

package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func TestEncodedLineRoles(t *testing.T) {
	d, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	const first = "<sales@example.test>"
	const second = "<staff@example.test>"
	const join = "%0D%0a"
	const header = "Cc: "
	check := func(input string, want bool) {
		t.Helper()
		det, err := d.DetectPayload([]byte(input))
		if err != nil || det.Incomplete || det.ScannedBytes != len(input) {
			t.Fatal("coverage", err)
		}
		ev := det.Evidence
		got := ev.DominantChain == "encoded_recipient_header"
		if got != want {
			t.Fatalf("%q: got %q, want header %t", input, ev.DominantChain, want)
		}
		if want && (!det.Alert || det.Review || !ev.Localized || !ev.Decoded || det.Source != secvec.PayloadFromBehavior ||
			det.Family != secvec.ClassCRLF || ev.ByteStart != len(first) || ev.ByteEnd != len(input)) {
			t.Fatalf("bad line attribution %+v", ev)
		}
	}
	s := first + join + header + second
	check(s, true)
	check(first+join+"Bcc:"+second, true)
	check(first+join+"to:<operations>", true)
	for _, other := range []string{
		"", " ", "\r\n", "\n", "%0d", "%0a", "%250d%250a", "%0D\n", "\r%0A",
	} {
		check(first+other+header+second, false)
	}
	for _, other := range []string{
		"Subject: " + s, "mailto:" + s, "Note " + s, "notes" + join + header + second,
		first + join + "Team:" + second, first + join + "Cc: <", first + join + "Cc: <>",
		first + join + "Cc: <two addresses>", first + join + "Cc: <sales@>",
		first + join + "Cc: <sales@@example.test>", first + join + header + second + " other",
		first + join + "cc:" + join + second, first + join + "Cc: <" + strings.Repeat("a.", 68) + "b>",
	} {
		check(other, false)
	}
}
