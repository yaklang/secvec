package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func TestPayloadLiteralGuards(t *testing.T) {

	for _, reader := range literalReaders(t) {
		check := func(raw, label string, want bool) {
			t.Helper()
			r := readLiteral(t, reader, []byte(raw))
			var v secvec.PVec2x
			if got := r.claim.Explains(secvec.MeasureLiteralSignals(&v), label); got != want {
				t.Errorf("literal %q got %v, want %v", raw, got, want)
			}
			v[secvec.DimPrimCmdShellMeta] = 1
			if r.claim.Explains(secvec.MeasureLiteralSignals(&v), label) {
				t.Errorf("unrelated primitive suppressed on %q", raw)
			}
		}
		const ref = "/* ../../src/app.go lines[1:3,5] */"
		for _, raw := range []string{ref, "<!-- ../a/file.ts line[52] -->", "   {* ../main.rs hl[2:5] *} "} {
			check(raw, secvec.ClassPathTraversal, true)
		}
		for _, raw := range []string{
			"{* ../../lib/items.py ln[1:6] hl[2, 4:5] *}",
			"<!-- ../ui/file.ts lines[3, 5] highlight[5] -->",
			"/* ../types.go ln[2:4] */",
		} {
			check(raw, secvec.ClassPathTraversal, true)
		}
		for _, label := range []string{"ln[1:]", "hl[1, ]", "hl[1,  2]", "ln[1] ln[1]", "hl[1] hl[2]", "ln[2] hl[3] hl[4]", "ln[1:3] hl[2] extra", "hl[4] ln[2:4]", "ln[4] hl[3:1:2]"} {
			check("/* ../src/file.go "+label+" */", secvec.ClassPathTraversal, false)
		}
		for _, raw := range []string{
			ref + "x", ref + ref, ref[:len(ref)-1], ref + " %20", ref + "\\", ref + "\x00",
			strings.Replace(ref, "1:3", "1:3:7", 1), strings.Replace(ref, "3,5", "3,", 1),
			strings.Replace(ref, "1:3,5", "", 1), strings.Replace(ref, "lines", "invoke", 1),
			strings.Replace(ref, "app.go", "../next.go", 1), strings.Replace(ref, "app.go", "app", 1),
			strings.Replace(ref, "app.go", "app%2ego", 1), strings.Replace(ref, "src/", strings.Repeat("a/", 260), 1),
			"../src/app.go", "/* ../src/app.go */", "{* ../src/app.go hl[5] */", "/* ../../../app.go lines[bad] */",
			"/* ../src/app.go lines[1] *hl[2] /",
		} {
			check(raw, secvec.ClassPathTraversal, false)
		}
		const display = `<span>{{ gettext "ui.next" }}</span>`
		check(display, secvec.ClassSSTI, true)
		check(display+" {{other}}", secvec.ClassSSTI, false)
		check(display+" %7B%7B", secvec.ClassSSTI, false)
		check(display, secvec.ClassPathTraversal, false)
		const label = "[%msg:screen::item_24::short-name%]"
		check(label, secvec.ClassSuspiciousObfusc, true)
		check(label, secvec.ClassSSTI, false)
		for _, raw := range []string{
			label + "x", label + label, " " + label, label[:len(label)-1],
			"[%msg:screen%]", "[%msg:screen:::item%]", "[%msg::item%]", "[%msg:a::%]",
			"[%msg:screen::item%20name%]", "[%msg:screen::item(1)%]", "[%msg:screen::item\x00%]",
			"[%msg:screen::" + strings.Repeat("a", 65) + "%]",
		} {
			check(raw, secvec.ClassSuspiciousObfusc, false)
		}
	}
}

func TestPayloadContextAsset(t *testing.T) {
	m, err := secvec.DefaultPayloadContext()
	if err != nil || m == nil {
		t.Fatalf("context asset: %v", err)
	}
	if !(m.Weak < m.Decision && m.Decision < m.High) {
		t.Fatal("invalid operating points")
	}
}
