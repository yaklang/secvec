package secvec

import (
	"strings"
	"testing"
)

func TestEncodedLineRoles(t *testing.T) {
	d, err := DefaultPayloadModel()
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
		if want && (!det.Alert || det.Review || !ev.Localized || !ev.Decoded || det.Source != PayloadFromBehavior ||
			det.Family != ClassCRLF || ev.ByteStart != len(first) || ev.ByteEnd != len(input)) {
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

func TestEncodedLineCallRequiresBothSides(t *testing.T) {
	// Placeholder identifier only. Changes in the role of the preceding
	// name, the newline or the argument must invalidate this witness.
	const sample = "exec%20%23note%0d%0a%20%28placeholder%29"
	check := func(raw string, want bool) {
		t.Helper()
		s := newPayloadStream([]byte(raw))
		defer s.close()
		if !s.next() {
			t.Fatal(s.err)
		}
		var d PayloadDetection
		if got := s.lineWitness(&d); got != want {
			t.Fatalf("call binding %v, want %v for %q", got, want, raw)
		}
		if want && (!d.Alert || d.Review || !d.Evidence.Decoded || !d.Evidence.Localized ||
			d.Evidence.ByteStart != 0 || d.Evidence.ByteEnd != len(raw) || d.Family != ClassCodeWebShell) {
			t.Fatalf("bad attribution %+v", d.Evidence)
		}
	}
	check(sample, true)
	for _, pair := range [][2]string{
		{"exec", "trim"}, {"exec", "execute"}, {"%23", "#"}, {"%23note", "note"},
		{"%0d%0a", "%0a"}, {"%0d%0a", "\r\n"}, {"placeholder", "alpha%2cbeta"},
		{"placeholder", ""}, {"%29", ""}, {"%29", "%29&more=true"},
	} {
		check(strings.Replace(sample, pair[0], pair[1], 1), false)
	}
	check("Example "+sample, false)
	check(sample, true)
}
