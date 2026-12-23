package secvec

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestLaunchTrackBoundaries(t *testing.T) {
	e := getRulesEngine()
	const urlText = "https://example.invalid/fixture"
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		check := func(b string, want int32) {
			t.Helper()
			for _, tr := range []ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
				v := b
				if tr == ragel.TrackDecoded {
					v = strings.ReplaceAll(url.QueryEscape(b), "+", "%20")
				}
				if _, err := p.ScanStream([]byte(v), 0, ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, sc); err != nil {
					t.Fatal(err)
				}
				if got := sc.TrackReg(tr, e.regs.scalarLaunch); got != want {
					t.Errorf("track %v on %q got %d want %d", tr, b, got, want)
				}
			}
		}
		for _, gap := range []string{" ", "  ", "\t", " \t "} {
			check("sh"+gap+"-c"+gap+"'pwd'", launchCommand)
			check("curl"+gap+urlText+gap+"|"+gap+"sh", launchPipeline)
			check("curl"+gap+urlText+gap+"|"+gap+"wc", 0)
		}
		// A removed comment may corroborate a decoded launch, never a raw one.
		if _, err := p.ScanStream([]byte("sh%20%2F%2Anote%2A%2F%20-c%20pwd"), 0, ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, sc); err != nil {
			t.Fatal(err)
		}
		if sc.TrackReg(ragel.TrackRaw, e.regs.scalarLaunch) != 0 || sc.TrackReg(ragel.TrackDecoded, e.regs.scalarLaunch) != launchCommand {
			t.Error("comment provenance lost")
		}
		check("cmd.exe /C dir", launchCommand)
		for _, wrapper := range []string{"command", "busybox", "exec"} {
			for _, gap := range []string{"; ", " | ", " & "} {
				check(wrapper+gap+"pwd", 0)
			}
			check(wrapper+" pwd", launchCommand)
		}
		check("PATH=/tmp/tools:$PATH pwd", launchCommand)
		check("path=/tmp/tools:$PATH pwd", 0)
		check("PyThOnPaTh=/tmp/sample python3 report.py", 0)
		check("PYTHONPATH=/tmp/sample python3 report.py", launchCommand)
		check("cat <(pwd)", launchCommand)
		check("python3 -c 'subprocess.run(preview)'", launchProcess)
		check("python3 -c 'print(\"subprocess.run(preview)\")'", 0)
		check("python3 -c 'other.run(preview)'", 0)
		check("python3 -c 'subprocess.run()'", 0)
		for _, s := range []string{"curl " + urlText, "curl " + urlText + " || sh", "curl " + urlText + " |", "curl " + urlText + " | sh notes",
			"man sh -c pwd", "sh -c", "sh -c 'pwd", "sh -c 'pwd' extra", "sh -c\npwd", "sh -c 'pwd'\x00",
			"sh -c # pwd", "sh -c 'pwd' # note", "busybox ", "timeout 1", "sh " + strings.Repeat(" ", 510) + "-c pwd"} {
			check(s, 0)
		}
	}
}

func TestLaunchPayloadWitness(t *testing.T) {
	for n, v := range []string{"sh -c pwd", "sh%20-c%20pwd"} {
		s := newPayloadStream([]byte(v))
		if !s.next() {
			t.Fatal(s.err)
		}
		var d PayloadDetection
		if !s.launchWitness(&d) || d.Family != ClassCMDi || !d.Alert || d.Review || d.Source != PayloadFromBehavior ||
			d.Evidence.ByteStart != 0 || d.Evidence.ByteEnd != len(v) || d.Evidence.Decoded != (n == 1) ||
			!d.Evidence.Localized || d.Evidence.DominantChain != "shell_command" {
			t.Errorf("bad evidence for %q, %+v", v, d.Evidence)
		}
		if s.launchWitness(&PayloadDetection{Prediction: Prediction{AllowlistVetoed: true}}) || s.launchWitness(&PayloadDetection{Alert: true}) {
			t.Error("overrode a prior decision")
		}
		s.sum.inCodeFence = true
		if s.launchWitness(&PayloadDetection{}) {
			t.Error("promoted fenced example")
		}
		s.close()
	}
}

func TestPlainDocumentBoundaries(t *testing.T) {
	for _, lf := range []string{"\n", "\r\n"} {
		table := "sku,amount" + lf + "A,3.60" + lf + "B,1.00"
		if !plainDocumentCollision([]byte(table), ClassCRLF) || plainDocumentCollision([]byte(table), ClassSQLi) {
			t.Error("CSV resolution leaked across families")
		}
		for _, extra := range []string{"field: data", "value", "a,=b", "a,b,c", "a,\x00"} {
			if plainCSV([]byte(table + lf + extra)) {
				t.Error(extra)
			}
		}
	}
	page := "<!DOCTYPE html><html><head><title>Library</title></head><body><h2>Open hours</h2></body></html>"
	form := "<form method='get' action='/catalog/find'><input type='search' name='query'><button>Find</button></form>"
	if !plainDocumentCollision([]byte(page), ClassXXE) || !plainDocumentCollision([]byte(form), ClassXSS) {
		t.Fatal("missing document proof")
	}
	for _, v := range []string{strings.Replace(page, "<head>", "<head><!--extra-->", 1), page + "text",
		strings.Replace(form, "/catalog", "//example.invalid", 1), strings.Replace(form, "search", "password", 1),
		strings.Replace(form, "search", "hidden", 1), strings.Replace(form, "query", "csrf_token", 1),
		strings.Replace(form, "<input", "<input onclick=''", 1), strings.Replace(form, "method", "action='/extra' method", 1),
		strings.Replace(form, "/catalog", "/../catalog", 1), form + form} {
		if plainHTML([]byte(v)) != "" {
			t.Error("unexpected resolution", v)
		}
	}
}

func TestShellOperandIsolation(t *testing.T) {
	for _, r := range []struct {
		s    string
		want bool
	}{
		{"sh -c ls -l /preview", true},
		{"sh -c 'ls -l /preview'", true},
		{"sh -c 'ls' -l /preview", false},
		{"sh -c ls -l /preview notes", false},
		{"sh -c ls --invalid", false},
		{"ls /preview", false},
		{"chroot / pwd", true},
		{"chroot relative pwd", false},
		{"eval 'pwd'", true},
		{"eval 'pwd' other", false},
		{"xargs -I{} pwd", true},
		{"xargs -I{} preview", false},
		{`Rscript -e 'system(label)'`, true},
		{`Rscript -e 'print("system(label)")'`, false},
		{`lua -e os.execute(label)`, true},
		{`lua -e 'os.execute(label)'junk`, false},
		{`lua -e 'other.os.execute(label)'`, false},
		{`node -e 'process.mainModule.require("child_process").spawn(label)'`, true},
		{`node -e 'other.require("child_process").spawn(label)'`, false},
		{`perl -e 'open(f,"preview.txt")'`, false},
		{`perl -e 'open(f,"|preview")'`, true},
		{`perl -e 'open(f,"preview")'`, false},
		{`perl -e 'qx(label)'`, true},
	} {
		if got := completeLaunchBytes([]byte(r.s)); got != r.want {
			t.Errorf("%q got %v", r.s, got)
		}
	}
}
