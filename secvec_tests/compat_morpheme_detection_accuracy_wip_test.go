//go:build secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
	"strings"
	"testing"
)

func TestMorphemePayloadBinding(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	const expr = "42' OR 6+5=11"
	for _, size := range []int{512, 2048, 8192, 16384, 32768} {
		start := size/2 - len(expr) - 1
		prefix := strings.Repeat("plain text ", start/11) + strings.Repeat(" ", start%11)
		end := start + len(expr)
		b := []byte(prefix + expr + "--" + strings.Repeat(" end text", (size-end-2)/9))
		b = append(b, bytes.Repeat([]byte(" "), size-len(b))...)
		r, err := m.DetectPayload(b)
		if err != nil || !r.Alert || r.Review || r.Incomplete || r.Family != secvec.ClassSQLi || r.ScannedBytes != len(b) ||
			!r.Evidence.Localized || r.Evidence.ByteStart != start || r.Evidence.ByteEnd != end ||
			r.Evidence.Index < 0 || r.Evidence.Index >= r.Segments {
			t.Errorf("bytes=%d %+v err=%v", len(b), r, err)
		}
	}
	for _, expr := range []string{"７' ＯＲ ６＋５＝１１", "71' 𝐀𝐍𝐃 30/3=10", "8' O\u200bR 2+8=10", "7'\u0085OR\u008524+2=26"} {
		b := []byte(expr + "--")
		r, err := m.DetectPayloadResult(b, secvec.PayloadResultOptions{})
		if err != nil || !r.Alert || r.Family != secvec.ClassSQLi || !r.Evidence.Localized || r.Evidence.Start < 0 || r.Evidence.End > len(b) {
			t.Errorf("input %q: %+v err=%v", expr, r, err)
		}
	}
	workspace := morpheme.NewWorkspace()
	for _, x := range []string{"15=15", "1+1=2", "1e0UNION", "1' normal words 7 OR 1+2=3", "Q4 5+6=11", "format = 8", "photo_022.jpg"} {
		workspace.ReduceField([]byte(x), morpheme.ModePayload, morpheme.FieldRequest{})
		w := workspace
		d := secvec.AssessIslands(w)
		if d.Recovered {
			t.Errorf("uncorroborated island for %q: %+v", x, d)
		}
	}
}

func TestMorphemeScalarNeedsFieldContext(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []string{"image_001.png", "id", "whoami", "like", "/var/log/app.log", "127.0.0.1", "10.0.2.3", "orders 52-08-94"} {
		r, err := m.DetectPayloadResult([]byte(x), secvec.PayloadResultOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if r.Alert && r.Uncertainty&secvec.RequiresFieldContext == 0 {
			t.Errorf("unqualified scalar %q: %+v", x, r)
		}
		if (x == "image_001.png" || x == "orders 52-08-94") && (r.Alert || r.Review) {
			t.Errorf("business scalar %q: %+v", x, r)
		}
		p := secvec.DetectionPolicy{Source: secvec.PayloadEvidenceRisk, AlertAt: .1, BlockAt: .1}
		a, err := r.Recommend(p)
		if err != nil || a.Block {
			t.Errorf("literal-only block %q: %+v err=%v", x, r, err)
		}
	}
}

func TestMorphemeRelationalBinding(t *testing.T) {
	model, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	w := morpheme.NewWorkspace()
	for _, s := range []string{"＇ ＵＮＩＯＮ ＳＥＬＥＣＴ 21,83--", "𝕤𝕖𝕝𝕖𝕔𝕥 * 𝕗𝕣𝕠𝕞 records--", "ſelect * from pages where slug='a'", "𝓼𝓮𝓵𝓮𝓬𝓽 52,18--"} {
		w.Scan([]byte(s), morpheme.DefaultConfig())
		d, err := model.DetectPayload([]byte(s))
		if err != nil || !d.Alert || d.Review || d.Incomplete || d.Family != secvec.ClassSQLi {
			t.Errorf("model %q %v alert=%v family=%s", s, err, d.Alert, d.Family)
		}
		got := secvec.AssessIslands(w)
		if !got.Recovered || got.Family != secvec.ClassSQLi || got.RawStart != 0 || got.RawEnd != uint32(len(s)) {
			mv := w.ProjectVector()
			vec := secvec.ProjectIslandFeatures(w, &mv)
			label, p := vec.RelationScore()
			t.Errorf("%s %s %.3f %+v %+v", s, label, p, got, w.EffectiveProjections())
		}
	}
	for _, s := range []string{"select 4,3", "select * from pages where slug='a'", "select * from shops where title='全角Ａ'", "documentation: select * from table -- note", "ＵＮＩＯＮ select", "ＳＥＬＥＣＴ a,", "ＳＥＬＥＣＴ * from vehicles", "ＳＥＬＥＣＴ title from page where valid=", "select * from items; 1,2--", "(select color from cars) UNION SELECT color,size FROM parts--"} {
		w.Scan([]byte(s), morpheme.DefaultConfig())
		if d := secvec.AssessIslands(w); d.Recovered {
			t.Errorf("unbound %q %+v", s, d)
		}
	}
}

func TestMorphemeIndexedRewritePayload(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	const pre = "lang=en&"
	const pair = "color[]=blue&color[0]=red"
	b := []byte(pre + pair + "&page=1")
	r, err := m.DetectPayloadResult(b, secvec.PayloadResultOptions{})
	if err != nil || !r.Alert || r.Family != secvec.ClassHPP || r.Attribution != string(secvec.PayloadFromStructure) || r.Uncertainty&(secvec.RequiresFieldContext|secvec.MissingScore) != secvec.RequiresFieldContext|secvec.MissingScore || !r.Evidence.Localized || r.Evidence.Start != len(pre) || r.Evidence.End != len(pre)+len(pair) {
		t.Errorf("alert=%t family=%s uncertainty=%v span=%d..%d err=%v", r.Alert, r.Family, r.Uncertainty, r.Evidence.Start, r.Evidence.End, err)
	}
	c, err := m.DetectPayloadResultWithCandidates(b, secvec.PayloadResultOptions{})
	if err != nil || !c.Alert || c.Family != r.Family || len(c.Candidates) != 0 {
		t.Errorf("structure produced classifier evidence, candidates=%d err=%v", len(c.Candidates), err)
	}
	for _, v := range []string{"color[]=blue&color[]=red", "color[]=blue&color[0]=blue", "color[]=blue&color[1]=red", "color[]=blue&Color[0]=red"} {
		d, err := m.DetectPayload([]byte(v))
		if err != nil || d.Alert {
			t.Errorf("adjacent control %q alert=%t err=%v", v, d.Alert, err)
		}
	}
}

func TestMorphemeScalarAuthorityPayload(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		term  string
		alert bool
	}{
		{"role=viewer&page=4&role=administrator", true},
		{"isAdmin=false&isAdmin=true", true},
		{"_method=GET&page=3&_method=PUT", true},
		{"_method=patch&_method=PATCH", false},
		{"_method=online&_method=offline", false},
		{"_method=PATCH&_method[]=GET", false},
		{"method=GET&method=PATCH", false},
		{"_method=GET&method=PATCH", false},
		{"admin=1&admin=0", true},
		{"admin=true&admin=1", false},
		{"role=reader&role=viewer", false},
		{"user=reader&user=administrator", false},
		{"color=red&color=blue", false},
		{"role=reader&Role=administrator", false},
		{"admin=1&admin=0&admin[]=1", false},
	} {
		r, e := m.DetectPayloadResultWithCandidates([]byte(tc.term), secvec.PayloadResultOptions{})
		if e != nil || r.Alert != tc.alert || tc.alert && (r.Family != secvec.ClassHPP ||
			r.Uncertainty&secvec.RequiresFieldContext == 0 || r.Evidence.Start != 0 || r.Evidence.End != len(tc.term) || len(r.Candidates) != 0) {
			t.Errorf("term=%q alert=%t family=%s err=%v", tc.term, r.Alert, r.Family, e)
		}
	}
}
