//go:build secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"github.com/yaklang/secvec"
	"reflect"
	"strings"
	"testing"
)

func TestDetectPayloadAccounting(t *testing.T) {
	for _, m := range []*secvec.Model{nil, {}, {Space: secvec.SpacePayload}} {
		if _, err := m.DetectPayload([]byte("hi")); err == nil {
			t.Fatal("accepted invalid model")
		}
	}
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range [][]byte{
		nil, []byte("value\x00\xfe\xff"), bytes.Repeat([]byte{0xff}, 18000),
		bytes.Repeat([]byte("xy"), 80000),
		bytes.Repeat([]byte("多语言 🏠\n\n"), 11000),
		[]byte(strings.Repeat("~~~\nlookup(a, b)\n~~~\n\n", 256)),
	} {
		saved := bytes.Clone(input)
		first, err := m.DetectPayload(input)
		if err != nil {
			t.Fatal(err)
		}
		if first.Incomplete != (len(input) == 0) || first.ScannedBytes != len(input) || first.Review && first.Alert || first.Incomplete && !first.Review {
			t.Fatalf("invalid disposition for %d input bytes", len(input))
		}
		e := first.Evidence
		if len(input) > 0 && (first.Segments <= 0 || e.Index < 0 || e.Index >= first.Segments || e.ByteStart < 0 || e.ByteEnd <= e.ByteStart || e.ByteEnd > len(input)) {
			t.Fatalf("invalid evidence for %d input bytes: %+v", len(input), e)
		}
		second, err := m.DetectPayload(input)
		if err != nil || !reflect.DeepEqual(first, second) || !bytes.Equal(input, saved) {
			t.Fatalf("unstable detection for %d bytes: %v", len(input), err)
		}
	}
}

func TestQuotedBracketEventTagWitness(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, atk := range []string{
		`<x 1=">" onxxx=1`,
		`<z k='>' onpointermove=1>`,
		`<img alt="a > b" onerror="alert(1)">`,
	} {
		got, err := m.DetectPayload([]byte(atk))
		if err != nil || !got.Alert || got.Review || got.Family != secvec.ClassXSS || !got.Evidence.Localized ||
			got.Evidence.ByteStart < 0 || got.Evidence.ByteStart >= got.Evidence.ByteEnd || got.Evidence.ByteEnd > len(atk) {
			t.Fatalf("expected localized XSS alert for %q, got %+v err=%v", atk, got, err)
		}
	}
	for _, benign := range []string{
		`<div title="a > b" class="card">Hello</div>`,
		`<p data-on="1" title="a>b">text</p>`,
		`<button one="1" title=">">ok</button>`,
		`<span title=">">onxxx=1</span>`,
	} {
		got, err := m.DetectPayload([]byte(benign))
		if err != nil || got.Alert || got.Review {
			t.Fatalf("expected benign pass for %q, got %+v err=%v", benign, got, err)
		}
	}
}
