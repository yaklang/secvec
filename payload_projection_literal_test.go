package secvec

import (
	"bytes"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func projectionEscape(text string, json bool) []byte {
	var b bytes.Buffer
	for _, c := range text {
		if json {
			fmt.Fprintf(&b, "\\u%04x", c)
		} else {
			fmt.Fprintf(&b, "&#%d;", c)
		}
	}
	return b.Bytes()
}

func TestEscapedProjection(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	small, err := DefaultPayloadModel64()
	if err != nil {
		t.Fatal(err)
	}
	raw := projectionEscape("SELECT avg(volume)", false)
	saved := bytes.Clone(raw)
	var v PVec2x
	contractBehavior(t, raw, func(s *contractInterval) {
		v = s.vector
		if !s.escaped(t, m) || s.vector != v || s.escaped(t, small) {
			t.Fatal("expected only the 128d dense-escape collision")
		}
		s.vector[DimPrimTemplateExpr] = 1
		s.pre.active |= 1 << (DimPrimTemplateExpr - 24)
		if s.escaped(t, m) {
			t.Fatal("independent primitive ignored")
		}
		s.vector[DimPrimTemplateExpr] = v[DimPrimTemplateExpr]
		s.pre.active &^= 1 << (DimPrimTemplateExpr - 24)
		s.vector[DimPrimSQLDML] = .5
		if s.escaped(t, m) {
			t.Fatal("independent confirmation ignored")
		}
		s.vector = v
		s.z.seed.sum.hardExploit = true
		if s.escaped(t, m) {
			t.Fatal("hard cue ignored")
		}
		s.z.seed.sum.hardExploit = false
	})
	r, err := m.DetectPayload(raw)
	if err != nil || r.Alert || r.Review || r.Incomplete || r.Risk != 0 || r.Family != "" || r.Source != PayloadFromContext || r.Prediction.Label != ClassSuspiciousObfusc ||
		!r.Prediction.IsAttack || r.ScannedBytes != len(raw) {
		t.Fatalf("model or accounting changed: %+v, %v", r, err)
	}
	seen := 0
	obs, err := m.DetectPayloadWithStructure(raw, ragel.SyntaxOptions{Languages: ragel.SyntaxAll}, func(a PayloadStructure) {
		seen++
		if a.Lexical != v || a.Length != len(raw) {
			t.Error("changed legacy vector")
		}
	})
	if err != nil || seen != 1 || !reflect.DeepEqual(r, obs) || !bytes.Equal(raw, saved) {
		t.Fatal("inconsistent projection observation", err)
	}
}

func TestProjectionBoundaries(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{
		"SELECT avg(volume) FROM sales", "SELECT avg(items.total)", "SELECT avg(val) extra", "SELECT avg(val) AS items",
		"SELECT avg(avg(volume))", "SELECT avg()", "SELECT avg(1+2)", "SELECT avg(1u)", "SELECT avg(7.3.2)",
		"SELECT avg('x')", "SELECT avg(x);", "SELECT avg(x),avg(y)", "SELECT avg(x_)",
		"SELECT avg(x) /* comment */", "SELECT avg(volume", "SELECT count(*)", "SELECT a.b(5)",
		"SELECT avg(x)" + string(rune(0)), "SELECT avg(x" + strings.Repeat(",y", 19) + ")",
	} {
		for _, json := range []bool{true, false} {
			contractBehavior(t, projectionEscape(text, json), func(s *contractInterval) {
				if s.escaped(t, m) {
					t.Errorf("unverified projection %q", text)
				}
			})
		}
	}
	for _, suffix := range []string{"&#41", "\\u0029", "%29", "\\x29", "&#x0a;"} {
		b := append(projectionEscape("SELECT avg(volume", false), suffix...)
		contractBehavior(t, b, func(s *contractInterval) {
			if s.escaped(t, m) {
				t.Error("mixed or incomplete transform", suffix)
			}
		})
	}
}

func FuzzScalarProjection(f *testing.F) {
	const word = `[a-z][a-z0-9]*(?:_[a-z0-9]+)*`
	const value = `(?:` + word + `|-?[0-9]+(?:\.[0-9]+)?)`
	valid := regexp.MustCompile(`(?i)^select ` + word + `\(` + value + `(?:, ?` + value + `)*\)$`)
	for _, text := range []string{"SELECT avg(value_2)", "SELECT ratio_3(alpha, -3.4, b)", "SELECT a(b(c))", "SELECT min(1) FROM xs", "SELECT rel(1,)", "SELECT a(-7u)"} {
		f.Add(text)
	}
	read := contractLayoutReader(f, false, false)
	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > ragel.MaxLayoutBytes || strings.IndexByte(text, 0) >= 0 {
			return
		}
		b := []byte(text)
		read(t, b, func(l contractLayout) {
			if !l.compact {
				return
			}
			_, _, _, _, scalar := l.facts.expressionRoles()
			// Restrict the oracle to ASCII. Case folding in the regexp package
			// also admits a small number of non-ASCII letters.
			if got, want := scalar, l.actions.Statistics().HighBytes == 0 && valid.Match(b); got != want {
				t.Fatalf("scalar projection %q: got %v, want %v", b, got, want)
			}
		})
	})
}
