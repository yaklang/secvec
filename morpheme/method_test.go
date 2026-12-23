package morpheme

import (
	"net/url"
	"reflect"
	"testing"
)

func TestMemberCallScope(t *testing.T) {
	w := NewWorkspace()
	cfg := DefaultConfig()
	cfg.Mode = ModeForm
	cfg.DeclaredOnly = true
	for _, extra := range []string{"", " + suffix"} {
		data := []byte(url.QueryEscape("Viewer.open('item:show(23)'" + extra + ");"))
		var expect MemberCall
		for i := 0; i <= len(data); i++ {
			w.Reset(cfg)
			w.FeedChunk(data[:i])
			w.FeedChunk(data[i:])
			w.InsertTransportBoundary()
			w.Finish()
			v := w.EffectiveMemberCall()
			if v == nil || !v.Named("Viewer", "open") || v.Named("viewer", "open") || v.Named("Viewer", "Open") ||
				v.Appended != (extra != "") || v.Argument.AssignedCall() != 1 || v.RawStart != 0 || v.FieldID != 0 ||
				int(v.RawEnd) != len(data)-3 || string(data[v.OperandStart:v.OperandEnd]) != url.QueryEscape("'item:show(23)'") {
				t.Fatalf("%q split %d: %+v", extra, i, v)
			}
			if i == 0 {
				expect = *v
			} else if !reflect.DeepEqual(expect, *v) {
				t.Fatalf("chunk dependent member at %d", i)
			}
		}
	}
	cfg = DefaultConfig()
	for _, v := range []string{"a.show('x', 'y')", "a.show('x');b", "a.show('x')/**/", "a.show('x'", "b.a.show('x')", "a. /**/ show('x')", "a.show(\"x\\t\")", "note a.show('x')", "a.show('x' + b())", "a.show('x'+'y')", "~~~\na.show('x')\n~~~"} {
		w.Scan([]byte(v), cfg)
		if w.EffectiveMemberCall() != nil {
			t.Errorf("promoted %q", v)
		}
	}
	w.Reset(cfg)
	w.FeedChunk([]byte("a."))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte("show('x')"))
	w.Finish()
	if w.EffectiveMemberCall() != nil {
		t.Fatal("member borrowed a receiver")
	}
}

func TestLiteralOptionBoundary(t *testing.T) {
	for value, want := range map[string]bool{
		"app-doc:/key green /count 20":                true,
		"view://example.test/path --record-id=a.txt":  true,
		"view://example.test?q=--bg=green":            false,
		"view://example.test/path --theme":            false,
		"view://example.test/path --theme=blue prose": false,
		"view://example.test/path --theme=":           false,
		"app:/help topics":                            false,
		"app:/help topics /more":                      false,
		"app://echo /help topics /more topics":        false,
		"app://echo/--label=value":                    false,
	} {
		var v LiteralForm
		for _, r := range value {
			v.feed(r)
		}
		if v.SchemeOptions() != want {
			t.Errorf("%q option ownership", value)
		}
	}
}
