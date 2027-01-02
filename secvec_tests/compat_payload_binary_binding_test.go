//go:build secvec_accuracy_wip

package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

// Inert header fragments only. No object graph, bytecode or load operation.
func TestBoundBinaryPrefix(t *testing.T) {
	const (
		lookup = `sample.class.forName('demo.Report');`
		field  = `data='`
		header = "cafebabe0000003d000301"
		stream = "aced00057372000b"
		form   = `kind:com.mchange.v2.c3p0.Sample={"settings":"HexAsciiSerializedMap:`
	)
	d, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	// With no surrounding fields the model already reports a localized
	// alert. Exercise the case where the document's other fields dominate.
	prefix := `{"items":[` + strings.Repeat(`{"name":"photo", "stored":true},`, 5) + `{"name":"report","value":"`
	check := func(raw, label, role, start, end string) {
		t.Helper()
		raw = prefix + raw
		out, err := d.DetectPayload([]byte(raw))
		if err != nil || out.ScannedBytes != len(raw) || out.Incomplete {
			t.Fatalf("coverage %+v, %v", out, err)
		}
		ev := out.Evidence
		if label == "" {
			if ev.DominantChain == "reflection_class_header" || ev.DominantChain == "typed_stream_header" {
				t.Fatalf("unrelated evidence %q in %q", ev.DominantChain, raw)
			}
			return
		}
		lo, hi := strings.Index(raw, start), strings.Index(raw, end)+len(end)
		if !out.Alert || out.Review || out.Family != label || out.Source != secvec.PayloadFromBehavior ||
			!ev.Localized || ev.InCodeFence || ev.DominantChain != role || ev.ByteStart != lo || ev.ByteEnd != hi ||
			ev.Decoded != strings.Contains(raw, "%") {
			t.Fatalf("want %s %s [%d,%d), got %s %s %t %t %+v", label, role, lo, hi, out.Family, out.Source, out.Alert, out.Review, ev)
		}
	}
	code := lookup + field + header
	check(code, secvec.ClassCodeWebShell, "reflection_class_header", "class.forName", header)
	check(form+stream, secvec.ClassDeserialization, "typed_stream_header", "com.mchange", stream)
	check(strings.Replace(form, "={", "=%7B", 1)+stream, secvec.ClassDeserialization, "typed_stream_header", "com.mchange", stream)
	for _, raw := range []string{
		header, lookup, field + header, form, stream, lookup + field + stream,
		lookup + "}" + field + header, lookup + "&" + field + header,
		lookup + "\n" + field + header, lookup + "/* note */" + field + header,
		strings.Replace(code, "sample.class", "sample.subclass", 1),
		strings.Replace(code, "demo.Report", "demo", 1),
		strings.Replace(code, "Report'", "Report\"", 1),
		strings.Replace(code, "003d", "0000", 1),
		strings.Replace(code, "000301", "000101", 1),
		"```text\n" + code + "\n```", "```\n" + form + stream + "\n```",
		form + header, strings.Replace(form, "Sample", "Sample&x", 1) + stream,
		strings.Replace(form, "c3p0.", "other.", 1) + stream,
		strings.Replace(form, "settings", "settings\":\"other\",\"next", 1) + stream,
	} {
		check(raw, "", "", "", "")
	}
	for _, raw := range []string{code, form + stream} {
		for i := 1; i < len(raw); i++ {
			check(raw[:i], "", "", "", "")
		}
	}
	check(lookup+" item = data.kind; "+field+header, secvec.ClassCodeWebShell, "reflection_class_header", "class.forName", header)
	check(lookup+" kind=7.class; "+field+header+"00", secvec.ClassCodeWebShell, "reflection_class_header", "class.forName", header)
	check(strings.Replace(lookup, "(", "%28", 1)+field+header, secvec.ClassCodeWebShell, "reflection_class_header", "class.forName", header)
	check(lookup+strings.Repeat(" ", 513)+field+header, "", "", "", "")
	check(lookup+" x=note.kind&x=more; "+field+header, "", "", "", "")
	check(form+"aced000573720000", "", "", "", "")
	// A later incomplete match must not overwrite a committed span.
	check(code+"; "+lookup, secvec.ClassCodeWebShell, "reflection_class_header", "class.forName", header)
}
