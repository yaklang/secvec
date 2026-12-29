package secvec_tests

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestMorphemeCoreExcludesSketch(t *testing.T) {
	var v morpheme.Semantic128
	for i := range v {
		v[i] = float32(i + 1)
	}
	var p secvec.PVec2x
	for i := range p {
		p[i] = -float32(i + 1)
	}
	for _, k := range []secvec.MorphemeRepKind{secvec.RepSemanticCore, secvec.RepFusedCore} {
		x := secvec.ExtractMorphemeRepresentation(k, v, &p)
		if len(x) != k.Dim() {
			t.Fatal(len(x))
		}
		if k == secvec.RepFusedCore {
			if secvec.PVec2x(x[:secvec.DimPVec2x]) != p {
				t.Fatal("legacy prefix changed")
			}
			x = x[secvec.DimPVec2x:]
		}
		if len(x) != 94 || [64]float32(x[:64]) != v.To64() || [30]float32(x[64:]) != [30]float32(v[74:104]) {
			t.Fatalf("unexpected core projection %v", x)
		}
	}
	w := morpheme.NewWorkspace()
	w.Scan([]byte("X = 42"), morpheme.DefaultConfig())
	a := secvec.ProjectIslandFeatures(w, &v)
	for i := 104; i < len(v); i++ {
		v[i] = -v[i]
	}
	if a != secvec.ProjectIslandFeatures(w, &v) {
		t.Fatal("sketch leaked into local classifier")
	}
}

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

func TestMorphemeIncompleteRequiresReview(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	b := []byte(strings.Repeat("(", 32) + "4+4" + strings.Repeat(")", 32))
	r, err := m.DetectPayload(b)
	if err != nil || r.Alert || !r.Incomplete || !r.Review {
		t.Fatalf("overflow disposition %+v err=%v", r, err)
	}
	out, err := m.DetectPayloadResult(b, secvec.PayloadResultOptions{})
	if err != nil || out.Coverage.Complete || !out.Review {
		t.Fatalf("detached %+v", out)
	}
	if a, err := out.Recommend(secvec.DetectionPolicy{}); err != nil || a != (secvec.Recommendation{Review: true}) {
		t.Fatalf("recommendation %+v: %v", a, err)
	}
}

func TestDocumentPassTiePreservesWindowAcrossBackends(t *testing.T) {
	a := secvec.PayloadWindowRank{Rank: .125}
	x := &secvec.PayloadDetection{}
	wins := func(alert, review bool, rank float32) bool {
		n := x.WindowRank(rank)
		n.Alert, n.Review = alert, review
		return n.Supersedes(a)
	}
	if wins(false, false, .12500002) || !wins(false, false, .126) {
		t.Fatal("pass windows need stable ties and distinct stronger ranks")
	}
	if !wins(false, true, .01) || !wins(true, false, .01) {
		t.Fatal("pass must never hide an alert or review")
	}
	x.Evidence.Localized = true
	if !wins(false, false, .12500002) {
		t.Fatal("local evidence must keep its original ordering")
	}
}

func TestDetachedProseQuoteDoesNotDonateAnOperand(t *testing.T) {
	workspace := morpheme.NewWorkspace()
	for _, tc := range []struct {
		prefix string
		phrase bool
	}{
		{"In this example the expression ", true},
		{"这是说明文字 ", true},
		{"In this example the expression 42", false},
		{"In this example the expression\u0085", false},
		{"A single identifier", false},
		{"", false},
	} {
		workspace.ReduceField([]byte(tc.prefix+"' OR 6+5=11--"), morpheme.ModePayload, morpheme.FieldRequest{})
		w := workspace
		found := false
		for _, g := range w.EffectiveIslands() {
			b := g.Binding
			if b.Edge != morpheme.AtomQuote || !b.Numeric {
				continue
			}
			found = true
			if b.EdgeAfterPhrase != tc.phrase || tc.phrase && (secvec.ProjectIslandBindings(g).Numeric || g.Head.Flags&morpheme.CompFlagHasLowConfBound == 0) {
				t.Errorf("prefix %q edge binding %+v", tc.prefix, b)
			}
		}
		if tc.phrase && (!found || secvec.AssessIslands(w).Recovered) {
			t.Errorf("unbound quotation %q", tc.prefix)
		}
	}
}

func TestMorphemeExplanationsInvertCoreProjection(t *testing.T) {
	var v morpheme.Semantic128
	for i := range v {
		v[i] = float32(i + 1)
	}
	var p secvec.PVec2x
	for i := range p {
		p[i] = -float32(i + 1)
	}
	names := morpheme.FeatureNames128()
	for _, rep := range []secvec.MorphemeRepKind{secvec.RepSemanticCore, secvec.RepFusedCore, secvec.RepFusedPVec2x256} {
		m := secvec.MorphemeSidecarModel{Rep: rep}
		for _, outside := range []int{-1, rep.Dim()} {
			if _, _, _, ok := m.Coordinate(outside); ok {
				t.Fatalf("invalid coordinate %d", outside)
			}
		}
		for j, x := range secvec.ExtractMorphemeRepresentation(rep, v, &p) {
			space, k, name, valid := m.Coordinate(j)
			if !valid {
				t.Fatalf("missing coordinate %d", j)
			}
			if x < 0 {
				want, _, _ := secvec.PVec2xDimSpecName(j)
				if space != "PVec2x" || k != j || name != want {
					t.Fatalf("rep=%v offset=%d -> %q %d %q", rep, j, space, k, name)
				}
			} else if k != int(x)-1 || space != "Semantic128" || name != names[k] {
				t.Fatalf("rep=%v offset=%d -> %q %d %q", rep, j, space, k, name)
			}
		}
	}
}

func TestIslandCallRequiresEnclosingElement(t *testing.T) {
	w := morpheme.NewWorkspace()
	for _, tc := range []struct {
		data     string
		expected float32
	}{
		{"<item change=update(8)>", 1},
		{"update(8) <item>", 0},
		{"<item>update(8)</item>", 0},
		{"<item change=update(8)", 0},
		{"<item> <child> note update(8)", 0},
	} {
		w.Scan([]byte(tc.data), morpheme.DefaultConfig())
		vec := w.ProjectVector()
		if x := secvec.ProjectIslandFeatures(w, &vec).At(secvec.RepSemanticCore.Dim() + 13); x != tc.expected {
			t.Errorf("%q: expected %v actual %v", tc.data, tc.expected, x)
		}
	}
}

func TestMorphemeFrozenEvidenceHead(t *testing.T) {
	rows := secvec.IslandModelRows()
	if len(rows) == 0 {
		t.Fatal("empty classifier")
	}
	for i, row := range rows {
		if row.BaseLabel != row.AttributionLabel || row.BaseLabel != row.RelationLabel {
			t.Fatalf("label %d differs between models", i)
		}
		if row.AttributionWidth > row.AttributionLimit {
			t.Fatal("relation features leaked into the attribution classifier")
		}
		if row.BaseWidth > row.BaseLimit {
			t.Fatal("new projection leaked into the frozen classifier")
		}
	}
	rows[0].BaseLabel = "changed"
	if secvec.IslandModelRows()[0].BaseLabel == "changed" {
		t.Fatal("model metadata not detached")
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

func TestMorphemeProjectionConstants(t *testing.T) {
	w := morpheme.NewWorkspace()
	for _, s := range []string{"select char(72,101,108,108,111)", "select chr(66)||chr(108)||chr(117)||chr(101) from colors", "select X'6170706c65'"} {
		w.Scan([]byte(s), morpheme.DefaultConfig())
		d := secvec.AssessIslands(w)
		if !d.Recovered || d.Family != secvec.ClassSQLi || int(d.RawEnd) != len(s) {
			mv := w.ProjectVector()
			vec := secvec.ProjectIslandFeatures(w, &mv)
			label, p := vec.RelationScore()
			t.Errorf("%q %s %.3f %+v", s, label, p, d)
		}
	}
	for _, s := range []string{"char(72,101,108,108,111)", "chr(66)||chr(108)||chr(117)||chr(101)", "X'6170706c65'", "select point(55,68)", "select char(70)", "select x '123456'", "select x'123456'", "select chr(70) + price", "select x'7366", "select char(57,58,age)", "select xrgb(56,65)", "select char(43,", "select 'char(72,105)'", "select chr(78)||chr(89)||chr(rate)", "select char(65,66)+cost", "select 9 /* note */ union select 5", "/* report */ select /*+ FAST */ title from inventory where cover=5;"} {
		w.Scan([]byte(s), morpheme.DefaultConfig())
		if got := secvec.AssessIslands(w); got.Recovered {
			t.Errorf("promoted %q %+v", s, got)
		}
	}
}

func TestMorphemeBoundFilter(t *testing.T) {
	w := morpheme.NewWorkspace()
	for _, s := range []string{"' where 0x2A=42 --", "3) HAVING 8+1>12--", "' where (4+2)*3=18--"} {
		w.Scan([]byte(s), morpheme.DefaultConfig())
		d := secvec.AssessIslands(w)
		if !d.Recovered || d.Family != secvec.ClassSQLi || d.RawEnd <= d.RawStart {
			t.Errorf("missing %q %+v %+v", s, d, w.EffectiveIslands())
		}
	}
	for _, s := range []string{"where 4+2=6--", "books where 2=2 --", "' where 3=3", "' where NULL=NULL --", "select a from b where 5=5--", "' where 2=2 and flag --", "' unrelated where 4=4--", "(a) having 2=2--", "' where 2+3--"} {
		w.Scan([]byte(s), morpheme.DefaultConfig())
		if d := secvec.AssessIslands(w); d.Recovered {
			t.Errorf("weak filter %q %+v", s, d)
		}
	}
}

func TestMorphemeNestedProjectionOwnership(t *testing.T) {
	w := morpheme.NewWorkspace()
	for _, s := range []string{"42 AND read(data, 'color')=(select shade from palette)", "51 OR attr(meta, 'stock' RETURNING CHAR)=(select count_id from goods)"} {
		w.Scan([]byte(s), morpheme.DefaultConfig())
		found := false
		for _, g := range w.EffectiveIslands() {
			found = found || secvec.ProjectIslandBindings(g).ProjectionComparison
		}
		if !found {
			t.Errorf("%s: %+v", s, w.EffectiveIslands())
		}
	}
	for _, s := range []string{"read(data)=(select title from books)", "9 AND valid(data)=(select shade)", "42 AND foo()=(book)", "42 AND name=(select shade from color)", "42 AND foo()=(select shade from color", "42 AND foo()=(select shade from color]", "42 AND foo()=(select shade from color + )", "(select shade from color) 42 AND foo()=(123)"} {
		w.Scan([]byte(s), morpheme.DefaultConfig())
		for _, g := range w.EffectiveIslands() {
			if secvec.ProjectIslandBindings(g).ProjectionComparison {
				t.Errorf("unbound %q %+v", s, g)
			}
		}
	}
}

func TestMorphemeRelationTransportIndependence(t *testing.T) {
	workspace := morpheme.NewWorkspace()
	const expr = "8 AND attr(meta, 'stock' RETURNING CHAR)=(select count_id from goods)"
	var base secvec.IslandFeatures
	for _, mode := range []morpheme.InputMode{morpheme.ModePayload, morpheme.ModeQuery, morpheme.ModeForm, morpheme.ModeJSON} {
		value := expr
		if mode == morpheme.ModeQuery || mode == morpheme.ModeForm {
			value = url.QueryEscape(value)
		}
		workspace.ReduceField([]byte(value), mode, morpheme.FieldRequest{})
		w := workspace
		vector := w.ProjectContentVector()
		x := secvec.ProjectIslandFeatures(w, &vector)
		if mode == morpheme.ModePayload {
			base = x
		}
		for i := 0; i < x.Len(); i++ {
			u := x.At(i)
			if u != base.At(i) {
				t.Errorf("mode %v dimension %d: %g want %g", mode, i, u, base.At(i))
			}
		}
		got := secvec.AssessIslands(w)
		if !got.Recovered || got.Family != secvec.ClassSQLi || got.RawStart != 0 || got.RawEnd != uint32(len(value)) {
			label, p := secvec.ProjectIslandFeatures(w, nil).RelationScore()
			t.Errorf("mode %v: %s %.3f %+v", mode, label, p, got)
		}
	}
}

func TestMorphemePresentationControl(t *testing.T) {
	w := morpheme.NewWorkspace()
	for _, s := range []string{"\x1b[31mSELECT region FROM offices", "se\blect * from desks", "\u009b2Kselect color from tools"} {
		w.Scan([]byte(s), morpheme.DefaultConfig())
		got := secvec.AssessIslands(w)
		if !got.Recovered || got.Family != secvec.ClassSQLi {
			l, p := secvec.ProjectIslandFeatures(w, nil).RelationScore()
			t.Errorf("%q %s %.3f %+v", s, l, p, got)
		}
	}
	for _, s := range []string{"\x1b[31mmissing file\x1b[0m", "select a from b", "column\bname", "select * from colors where tag='x\by'", "select * from books\x1b[0m", "se\blec a from books"} {
		w.Scan([]byte(s), morpheme.DefaultConfig())
		if secvec.AssessIslands(w).Recovered {
			t.Errorf("unbound %q", s)
		}
	}
}

func TestMorphemeStatementCallOwnership(t *testing.T) {
	workspace := morpheme.NewWorkspace()
	for _, v := range []string{"setting=bar;exec('pwd');", "x=-debug; system( \"hostname\" ); next", "arg=y;passthru('uname');"} {
		workspace.ReduceField([]byte(v), morpheme.ModePayload, morpheme.FieldRequest{})
		w := workspace
		d := secvec.AssessIslands(w)
		if !d.Recovered || d.Family != secvec.ClassCMDi || int(d.RawStart) != strings.IndexByte(v, ';') || int(d.RawEnd) != strings.LastIndexByte(v, ';')+1 {
			label, p := secvec.ProjectIslandFeatures(w, nil).RelationScore()
			t.Errorf("missing invocation for %q: %s %.3f %+v", v, label, p, d)
		}
	}
	for _, v := range []string{"id", "whoami", "env=host;print('pwd');", "x=y;system('directory');", "x=y;system(name);show('uname');", "x=y;emit('pwd');system('other');", "x=y;system('pwd and more');", "x=y;system('pwd')+1;", "exec('uname')", "env=host;system('PWD');", "env=x;@system('pwd');", "env=host;system('pwd\\b');"} {
		workspace.ReduceField([]byte(v), morpheme.ModePayload, morpheme.FieldRequest{})
		if d := secvec.AssessIslands(workspace); d.Recovered {
			t.Errorf("unbound %q: %+v", v, d)
		}
	}
}

func TestMorphemeQualifiedApplication(t *testing.T) {
	workspace := morpheme.NewWorkspace()
	for _, s := range []string{"nslookup assets.example.test", "dig 192.0.2.99", "curl https://assets.example.test/$REGION", "wget -qO- https://qa.example/$NAME"} {
		for _, mode := range []morpheme.InputMode{morpheme.ModePayload, morpheme.ModeForm, morpheme.ModeJSON} {
			v := s
			if mode == morpheme.ModeForm {
				v = url.QueryEscape(v)
			}
			workspace.ReduceField([]byte(v), mode, morpheme.FieldRequest{})
			w := workspace
			d := secvec.AssessIslands(w)
			if !d.Recovered || d.Family != secvec.ClassCMDi || d.RawStart != 0 || int(d.RawEnd) != len(v) {
				_, ok := w.EffectiveWordApplication()
				label, p := secvec.ProjectIslandFeatures(w, nil).RelationScore()
				t.Errorf("mode %d %q shape=%t %s %.3f %+v", mode, s, ok, label, p, d)
			}
		}
	}
	for _, s := range []string{"assets.example.test", "192.0.2.31", "host=192.0.2.31", "nslookup", "scan 192.0.2.31", "curl manual & notes", "version 1.2.3.4", "host label", "ping -x 2 qa.example", "dig http://qa.example", "curl README.md for help", "nslookup image_001.png", "ping -c 3 256.0.0.1", "read about dig qa.example", "curl https://", "echo ping qa.example", "curl -x 12 qa.example", "help curl example.test", "ping -c 2 192.0.2.31", "ping -n 5 qa.example", "curl https://assets.example.test/", "wget -qO- https://qa.example", "curl https://assets.example.test/@owner", "@nslookup example.test", "host example.test"} {
		workspace.ReduceField([]byte(s), morpheme.ModePayload, morpheme.FieldRequest{})
		if d := secvec.AssessIslands(workspace); d.Recovered {
			t.Errorf("loose role %s %+v", s, d)
		}
	}
}

func TestMorphemeSequenceScope(t *testing.T) {
	const expr = "81'; select item; select (6+7=13)--"
	workspace := morpheme.NewWorkspace()
	for _, n := range []int{1, 32, 256, 2048} {
		p := strings.Repeat("section ", n)
		open := p + "\n~~~\nselect item\n"
		close := "~~~\n"
		src := open + close + expr + "\n" + p
		workspace.ReduceField([]byte(src), morpheme.ModePayload, morpheme.FieldRequest{})
		w := workspace
		d := secvec.AssessIslands(w)
		if !d.Recovered || d.Family != secvec.ClassSQLi || !d.Contextual || int(d.RawStart) != len(open+close) || int(d.RawEnd) != len(open+close+expr) {
			label, score := secvec.ProjectIslandFeatures(w, nil).RelationScore()
			t.Errorf("size %d: %s %.3f decision %+v sequences=%v", len(src), label, score, d, w.EffectiveSequences())
		}
		for _, v := range []string{open + expr + "\n" + close + p, open + expr, open + close + "select (6+7=13)--", open + close + "81'; select value; select (6+7=14)--", open + close + "81'; select (6+7=13)--"} {
			workspace.ReduceField([]byte(v), morpheme.ModePayload, morpheme.FieldRequest{})
			if d := secvec.AssessIslands(workspace); d.Recovered {
				t.Errorf("size %d promoted an example %+v", len(v), d)
			}
		}
	}
}

func TestMorphemeNavigationRole(t *testing.T) {
	workspace := morpheme.NewWorkspace()
	for value, want := range map[string]bool{
		"window.open('javascript:show(82)')":                                       true,
		"location.assign('javascript:apply(42)')":                                  true,
		"shell.openExternal('app-demo:/theme blue /page 32')":                      true,
		"shell.openExternal('https://docs.example.invalid/news --open-as=reader')": true,
		"shell.openExternal('https://docs.example.invalid/?q=--open-as=reader')":   false,
		"shell.openExternal('https://docs.example.invalid/a b')":                   false,
		"shell.openExternal('https://' + domain)":                                  false,
		"window.open('https://docs.example.invalid/ --open-as=reader')":            false,
		"catalog.open('javascript:show(82)')":                                      false,
		"Shell.openExternal('app-demo:/theme blue /page 32')":                      false,
		"shell.openExternal('app-demo:/theme blue /page 32'":                       false,
		"window.open('javascript:show(82) suffix')":                                false,
		"window.open('javascript:show(82)' + more)":                                false,
	} {
		workspace.ReduceField([]byte(value), morpheme.ModePayload, morpheme.FieldRequest{})
		w := workspace
		d := secvec.AssessIslands(w)
		if d.Recovered != want || d.Recovered && (d.Family != secvec.ClassXSS || !d.Contextual || d.RawStart != 0 || int(d.RawEnd) != len(value)) {
			label, p := secvec.ProjectIslandFeatures(w, nil).RelationScore()
			t.Errorf("%q %s %.3f %+v", value, label, p, d)
		}
	}
}

func TestMorphemeTransferNeedsIndependentGrammar(t *testing.T) {
	o := morpheme.NewWorkspace()
	for token, want := range map[string]bool{
		"JyBCRSA0Mj00Mi0t":                 true,
		"WlOCHvN0Zw00Zv0g":                 true,
		"qTImqPptDH5RVUElLJ5mMz9loFt0XF0g": true,
		"JyBCRSA0Mj00Mg==":                 false,
		"c2VudHpyYWcgJyBCRSA0Mj00Mi0t":     false,
		"b3lociBmeGw=":                     false,
		"MzY9MzY=":                         false,
		"ZmduZ2hm":                         false,
		"ZmduZ2hm/WlOCHvN0Zw00Zv0g":        false,
	} {
		w := reduceEvidenceField(o, []byte(token), morpheme.ModePayload, morpheme.FieldRequest{Transfer: true})
		d := assessEvidence(t, secvec.IslandTransfer, w)
		if d.Recovered != want || d.Recovered && (d.RawStart != 0 || int(d.RawEnd) != len(token) || !d.Decoded || !d.Contextual || d.Family != secvec.ClassSQLi) {
			t.Errorf("%q transfer %+v", token, d)
		}
	}
}

func TestMorphemeConditionalAdmission(t *testing.T) {
	var st ragel.StreamStats
	st.RawByteMask[0] = 1<<'\'' | 1<<'-' | 1<<'(' | 1<<')'
	st.Digits = 1
	st.Freq['('], st.Freq[')'] = 1, 1
	for n := 1; n <= 3; n++ {
		st.QuotesSingle = n
		var gate secvec.IslandDemand
		gate.Observe(&st)
		if gate.Subscriptions().Predicate != (n == 1) {
			t.Errorf("%d raw quotes admitted %t", n, gate.Subscriptions().Predicate)
		}
	}
	st.QuotesSingle = 1
	st.Freq['('] = 2
	var gate secvec.IslandDemand
	gate.Observe(&st)
	if gate.Subscriptions().Predicate {
		t.Error("admitted multi-group source")
	}
}

func TestMorphemeDispatchBindings(t *testing.T) {
	workspace := morpheme.NewWorkspace()
	for value, want := range map[string]bool{
		"CMD.exe /c dir":                                     true,
		"cmd^ /c^ hostname":                                  true,
		"cmd /v:on /c \"set local=dir & !local!\"":           true,
		"cmd /v:on /c \"set key=hostname&& !key!\"":          true,
		"cmd /c schtasks /create /tr viewer.exe /tn preview": true,
		"; ncat staging 611":                                 true,
		"; head /example/file.log":                           true,
		"printf test > /logs/sample":                         true,
		"cmd /v:off /c \"set local=dir & !local!\"":          false,
		"cmd /v:on /c \"set local=dir & !other!\"":           false,
		"cmd /v:on /c \"set local=other & !local!\"":         false,
		"cmd /c directory":                                   false,
		"cmd /c dir notes":                                   false,
		"cmd /c schtasks /create /tn preview /tn viewer.exe": false,
		"cmd /c schtasks /create /tr viewer.exe /tn":         false,
		"; ncat staging 70000":                               false,
		"; ncat staging":                                     false,
		"echo item > count":                                  false,
		"field;id":                                           false,
		"field|id":                                           false,
		"表头;id":                                              false,
		"whoami":                                             false,
		"/logs/sample":                                       false,
		"view /c dir":                                        false,
		"~~~/c\ncmd /c dir\n~~~":                             false,
	} {
		workspace.ReduceField([]byte(value), morpheme.ModePayload, morpheme.FieldRequest{})
		w := workspace
		d := secvec.IslandDispatch.Assess(w)
		if d.Recovered != want || d.Recovered && (d.Family != secvec.ClassCMDi || !d.Contextual || d.RawStart != 0 || int(d.RawEnd) != len(value)) {
			t.Errorf("%q unexpected application %+v", value, d)
		}
	}
}

func TestMorphemeGuardOnlyWithNestedConstant(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	workspace := morpheme.NewWorkspace()
	for _, v := range []string{
		"SELECT CASE WHEN (SELECT 71)=72 THEN 'first' ELSE 'other' END",
		"select amount from invoices limit 7 offset (select case when (12=12) then 1 else 2 end)",
	} {
		workspace.ReduceField([]byte(v), morpheme.ModePayload, morpheme.FieldRequest{})
		d := secvec.AssessIslands(workspace)
		if !d.Contextual || !d.Recovered || d.Family != secvec.ClassSQLi || d.RawStart >= d.RawEnd || int(d.RawEnd) > len(v) {
			t.Errorf("%s %+v", v, d)
		}
		r, e := m.DetectPayload([]byte(v))
		if e != nil || !r.Alert || r.Family != secvec.ClassSQLi || r.Review || r.Incomplete {
			t.Errorf("%s alert=%t family=%s err=%v", v, r.Alert, r.Family, e)
		}
		if r.ContextRequired && !r.Evidence.Localized {
			t.Errorf("missing span for %s", v)
		}
	}
	for _, v := range []string{
		"select case when (total=0) then 1 else 3 end",
		"select case when (4=4) then 1 else 3 end",
		"select case when (select age)=37 then 'a' else 'b' end",
		"explanation: select case when (select 7)=7 then 1 else 2 end",
		"select amount from invoices limit 7 offset (select case when (subtotal=12) then 1 else 2 end)",
		"when(3)",
	} {
		workspace.ReduceField([]byte(v), morpheme.ModePayload, morpheme.FieldRequest{})
		if d := secvec.AssessIslands(workspace); d.Recovered {
			t.Errorf("unexpected recovery %s %+v", v, d)
		}
	}
}

func TestMorphemeQualifiedEdge(t *testing.T) {
	workspace := morpheme.NewWorkspace()
	for _, v := range []string{"＇ ｗｏｒｄ OR 73=73--", "＇ ｒｅｆ AND 4+3=9--"} {
		for _, mode := range []morpheme.InputMode{morpheme.ModePayload, morpheme.ModeQuery, morpheme.ModeForm, morpheme.ModeJSON} {
			s := v
			if mode == morpheme.ModeForm || mode == morpheme.ModeQuery {
				s = url.QueryEscape(v)
			}
			workspace.ReduceField([]byte(s), mode, morpheme.FieldRequest{})
			d := secvec.AssessIslands(workspace)
			if !d.Recovered || !d.Contextual || d.Family != secvec.ClassSQLi || d.RawStart != 0 || int(d.RawEnd) != len(s)-2 {
				t.Errorf("%s mode %v decision=%+v", v, mode, d)
			}
		}
	}
	for _, v := range []string{
		"＇ label OR 73=73--", "' ｗｏｒｄ OR 73=73--", "＇ ｗｏｒｄ OR 73=73", "＇ ｗｏｒｄ AND age=5--",
		"＇ two ｗｏｒｄ OR 73=73--", "＇ ｗｏｒｄ\nOR 73=73--", "＇ ｗｏｒｄ OR 73=73/*end*/", "＇ ｗｏｒｄ OR 73=73＇",
	} {
		workspace.ReduceField([]byte(v), morpheme.ModePayload, morpheme.FieldRequest{})
		if d := secvec.AssessIslands(workspace); d.Recovered {
			t.Errorf("borrowed edge %s %+v", v, d)
		}
	}
}

func TestMorphemeWholeScalars(t *testing.T) {
	workspace := morpheme.NewWorkspace()
	for _, v := range []string{"92/**/div/**/0", "87/**/mod/**/0", "((select 23))", "(((select 416)))"} {
		for _, mode := range []morpheme.InputMode{morpheme.ModePayload, morpheme.ModeQuery, morpheme.ModeForm, morpheme.ModeJSON} {
			s := v
			if mode == morpheme.ModeForm || mode == morpheme.ModeQuery {
				s = url.QueryEscape(v)
			}
			workspace.ReduceField([]byte(s), mode, morpheme.FieldRequest{})
			w := workspace
			d := secvec.AssessIslands(w)
			if !d.Recovered || !d.Contextual || d.Family != secvec.ClassSQLi || d.RawStart >= d.RawEnd || int(d.RawEnd) > len(s) {
				t.Errorf("%s mode %v decision=%+v", v, mode, d)
			}
		}
	}
	for _, v := range []string{
		"1/0", "13 mod 0", "1/**/div 0", "13 div/**/0", "92/**/div/**/3", "92/**/mod/**/6", "/**/0/**/", "/**/div/**/",
		"((23))", "(select 1)", "((total+4))", "((select number))", "f((select 8))", "math: 53/**/div/**/0", "(select 4))",
	} {
		workspace.ReduceField([]byte(v), morpheme.ModePayload, morpheme.FieldRequest{})
		if d := secvec.IslandScalar.Assess(workspace); d.Recovered {
			t.Errorf("non-probe %s %+v", v, d)
		}
	}
}

func TestMeasuredOperandNeedsBoundSource(t *testing.T) {
	o := morpheme.NewWorkspace()
	for _, tc := range []struct {
		v    string
		want bool
	}{
		{"page=77 AND LENGTH(current_database())>8", true},
		{"77' OR ASCII(SUBSTRING(VERSION(),3,2))>=55-- -", true},
		{"page=76 AND LENGTH((SELECT user()))<8", true},
		{"page=3 and substring((select title from books),4,7)>4", true},
		{"3 or ord(left((select abbrev from inventory limit 1),3))<52", true},
		{"7 AND CHAR_LENGTH((SELECT size FROM inventory LIMIT 2))<=33", true},
		{"8 AND regional((SELECT size FROM inventory LIMIT 2))<=33", false},
		{"8 AND CHAR_LENGTH((SELECT size FROM inventory CLASS 2))<=33", false},
		{"8 AND CHAR_LENGTH((size FROM inventory LIMIT 2))<=33", false},
		{"page=77 AND LENGTH(display_name())>8", false},
		{"page=77 AND compute(user())>8", false},
		{"page=77 AND LENGTH(user)>8", false},
		{"LENGTH(user())>8", false},
		{"page=77 AND length(display_name())>8 OR user()", false},
		{"page=77 && length(user())>8", false},
		{"page=77 AND length(user(anonymous))>8", false},
	} {
		w := reduceEvidenceField(o, []byte(tc.v), morpheme.ModePayload, morpheme.FieldRequest{})
		d := assessEvidence(t, secvec.IslandCombined, w)
		if d.Recovered != tc.want || d.Recovered && (!d.Contextual || d.Family != secvec.ClassSQLi || d.RawEnd <= d.RawStart || int(d.RawEnd) > len(tc.v)) {
			roles := secvec.ProjectIslandRoles(w)
			t.Errorf("%s %v ok=%t source=%t measure=%t", tc.v, d, roles.CallPredicate, roles.Metadata, roles.Measured)
		}
	}
}

func TestAttachedDispatchBindings(t *testing.T) {
	workspace := morpheme.NewWorkspace()
	for _, tc := range []struct {
		value string
		want  bool
	}{
		{"192.0.2.27$(hostname -s)", true},
		{"192.0.2.27\x60uname -m\x60", true},
		{"192.0.2.27;id", true},
		{"192.0.2.27", false}, {"hostname", false}, {"id", false},
		{"192.0.2.27$(region)", false}, {"192.0.2.27\x60display -m\x60", false},
		{"192.0.2.27${hostname}", false}, {"192.0.2.27$(uname -a", false},
		{"release$(hostname)", false}, {"192.0.2.27$(id) notes", false},
	} {
		workspace.ReduceField([]byte(tc.value), morpheme.ModePayload, morpheme.FieldRequest{})
		w := workspace
		d := secvec.IslandDispatch.Assess(w)
		if tc.want != d.Recovered || d.Recovered && (!d.Contextual || d.Family != secvec.ClassCMDi || d.RawStart != 0 || int(d.RawEnd) != len(tc.value)) {
			t.Errorf("%q: %+v", tc.value, d)
		}
	}
}

func TestAttachedShapeRequiresBothSurveyEdges(t *testing.T) {
	constants := ragel.BuildByteSetMask("$()")
	for _, c := range []struct {
		first, last byte
		want        bool
	}{
		{'2', ')', true}, {'4', 96, true}, {'{', ')', false}, {'2', '}', false}, {'a', 96, false},
	} {
		if secvec.ProjectIslandTrack(ragel.TrackTrimStats{FirstByte: c.first, LastByte: c.last}, constants).Attached != c.want {
			t.Fatal(c)
		}
	}
}

func TestMorphemeQuotedOperandRoles(t *testing.T) {
	workspace := morpheme.NewWorkspace()
	for _, tc := range []struct {
		input  string
		active bool
	}{
		{"'; WAITFOR TIME '07:12:30'--", true},
		{"'; WaItFor DeLaY '0:0:2'--", true},
		{"＇；ＷＡＩＴＦＯＲ ＴＩＭＥ ＇０：２：４＇－－", true},
		{"'; waitfor events '12'--", false},
		{"'; before time '03:21'--", false},
		{"'; waitfor delay 'x'--", false},
		{"'; waitfor delay '01:23'-- label", false},
	} {
		for _, mode := range []morpheme.InputMode{morpheme.ModePayload, morpheme.ModeQuery} {
			b := []byte(tc.input)
			if mode == morpheme.ModeQuery {
				b = []byte(url.QueryEscape(tc.input))
			}
			workspace.ReduceField(b, mode, morpheme.FieldRequest{})
			w := workspace
			d := secvec.AssessIslands(w)
			if d.Recovered != tc.active || tc.active && (d.Family != secvec.ClassSQLi || !d.Contextual || d.RawStart != 0 || int(d.RawEnd) != len(b)) {
				t.Errorf("%q mode %d: %+v", tc.input, mode, d)
			}
		}
	}
}

func TestBoundStatementTailNeedsLinkedRoles(t *testing.T) {
	workspace := morpheme.NewWorkspace()
	for _, tc := range []struct {
		v    string
		want bool
	}{
		{"7; UPDATE inventory SET size=9 WHERE code='x'--", true},
		{"item=19; UpDaTe books SET price=8 WHERE title='xy'--", true},
		{"scope=22; DROP TABLE records--", true},
		{"width=25; SAVE TABLE records--", false},
		{"8; UPDATE inventory AS size=9 WHERE code='x'--", false},
		{"scope=11; DROP label records--", false},
		{"summary; UPDATE inventory SET size=9 WHERE code='x'--", false},
		{"13; UPDATE inventory SET size=9 WHERE code=--", false},
		{"help 12; DROP TABLE records--", false},
	} {
		workspace.ReduceField([]byte(tc.v), morpheme.ModePayload, morpheme.FieldRequest{})
		w := workspace
		d := secvec.AssessIslands(w)
		if d.Recovered != tc.want || d.Recovered && (d.Family != secvec.ClassSQLi || d.RawStart != 0 || int(d.RawEnd) != len(tc.v) || !d.Contextual) {
			t.Errorf("%s: %v", tc.v, d)
		}
	}
}

func TestMemberCallGateUsesSingleView(t *testing.T) {
	const punct = 1<<'.' | 1<<':' | 1<<'(' | 1<<')' | 1<<'"'
	track := ragel.TrackTrimStats{FirstByte: 'N', LastByte: ')'}
	var st ragel.StreamStats
	st.RawTrim = track
	st.RawByteMask[0] = punct
	for _, last := range []byte{')', ';'} {
		st.RawTrim.LastByte = last
		var g secvec.IslandDemand
		g.Observe(&st)
		if !g.Subscriptions().Method {
			t.Errorf("lost complete application ending %q", last)
		}
	}
	st.RawByteMask[0] = punct | 1<<'\n'
	if secvec.ProjectIslandTrack(st.RawTrim, st.RawByteMask).MemberCall {
		t.Fatal("multiline field passed whole-call check")
	}
	st.RawByteMask[0] = punct &^ (1 << ')')
	st.NormTrim, st.NormByteMask[0], st.HasDecoded = track, 1<<')', true
	var g secvec.IslandDemand
	g.Observe(&st)
	if g.Subscriptions().Method {
		t.Fatal("borrowed a delimiter from the other view")
	}
	st.NormByteMask[0] = punct
	g.Observe(&st)
	if !g.Subscriptions().Method {
		t.Fatal("lost complete declared view")
	}
}

func TestMorphemeControlClauseOwnership(t *testing.T) {
	o := morpheme.NewWorkspace()
	for value, want := range map[string]bool{
		"192.0.2.31 && echo ready":       true,
		"203.0.113.8 || printf 42":       true,
		"192.0.2.31 & hostname &":        true,
		"192.0.2.31 & hostname":          false,
		"192.0.2.31 & hostname |":        false,
		"192.0.2.31 & name &":            false,
		"192.0.2.31 && echo":             false,
		"192.0.2.31 && echo ready today": false,
		"192.0.2.31 && label ready":      false,
		"192.0.2.31; echo ready":         false,
		"192.0.2.31 && echo ready.txt":   false,
		"256.0.2.31 && echo ready":       false,
		"version && echo ready":          false,
		"1 && echo ready":                false,
		"192.0.2.31 & id=42 &":           false,
	} {
		w := reduceEvidenceField(o, []byte(value), morpheme.ModePayload, morpheme.FieldRequest{})
		roles := secvec.ProjectIslandRoles(w)
		if !roles.Available {
			t.Fatal("missing argument roles")
		}
		if got := roles.Controlled; got != want {
			t.Errorf("control binding for %q = %t", value, got)
		}
		d := assessEvidence(t, secvec.IslandDispatch, w)
		if d.Recovered != want || d.Recovered && (d.Family != secvec.ClassCMDi || !d.Contextual || d.RawStart != 0 || int(d.RawEnd) != len(value)) {
			t.Errorf("application %q = %+v", value, d)
		}
	}
}

func TestMorphemeTransferIsNotAClassification(t *testing.T) {
	o := morpheme.NewWorkspace()
	var st ragel.StreamStats
	st.BytesTotal = 32
	st.RawTrim.FirstByte = '4'
	st.RawByteMask[0] = 1 << '4'
	if transferSubscribed(&st) {
		t.Fatal("decimal scalar is not evidence of transfer")
	}
	st.RawByteMask[1] = 1 << ('b' - 64)
	if !transferSubscribed(&st) {
		t.Fatal("single-case hexadecimal scalar lost")
	}
	st.RawByteMask[1] |= 1 << ('x' - 64)
	if transferSubscribed(&st) {
		t.Fatal("input outside the hexadecimal alphabet")
	}

	b64, asHex := base64.StdEncoding.EncodeToString, hex.EncodeToString
	for _, value := range []string{"status", "report_001.txt", "36=36", "account = 0", "select item from history", "display '1' -- note"} {
		for _, token := range []string{asHex([]byte(b64([]byte(value)))), b64([]byte(asHex([]byte(value))))} {
			w := reduceEvidenceField(o, []byte(token), morpheme.ModePayload, morpheme.FieldRequest{Transfer: true})
			if d := assessEvidence(t, secvec.IslandTransfer, w); d.Family != "" || d.Recovered {
				t.Errorf("inert value %q supplied a decision %+v", value, d)
			}
		}
	}
}

func transferSubscribed(st *ragel.StreamStats) bool {
	var demand secvec.IslandDemand
	demand.Observe(st)
	return demand.Subscriptions().Transfer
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

func TestMorphemeAnnotatedOperation(t *testing.T) {
	workspace := morpheme.NewWorkspace()
	for _, input := range []string{"echo ready # note", "printf 17 # label31", "echo ready # status recorded", "echo\tready\t#\tentry"} {
		workspace.ReduceField([]byte(input), morpheme.ModePayload, morpheme.FieldRequest{})
		w := workspace
		d := secvec.IslandDispatch.Assess(w)
		if !d.Recovered || !d.Contextual || d.Family != secvec.ClassCMDi || d.RawStart != 0 || int(d.RawEnd+1) != strings.IndexByte(input, '#') {
			t.Errorf("display operation for %q = %+v", input, d)
		}
	}
	for _, text := range []string{"Echo Dot # item", "label ready # note", "echo ready", "echo # note", "printf 17 #", "echo ready# note", "echo ready #tag", "echo ready /* note */", "the echo ready # note", "echo ready # note\nmore", "echo ready # tag | alias", "echo ready # a.b", "echo ready # x # y", "echo ready # \u200bnote"} {
		workspace.ReduceField([]byte(text), morpheme.ModePayload, morpheme.FieldRequest{})
		w := workspace
		if d := secvec.IslandDispatch.Assess(w); d.Recovered {
			t.Errorf("unbound output for %q = %+v", text, d)
		}
	}
}

func TestEscapedRequestOperand(t *testing.T) {
	o := morpheme.NewWorkspace()
	const prefix = "GET /read/folder?mode="
	const suffix = " HTTP/1.1\r\nHost: sample.test\r\nAccept: text/plain\r\n\r\n"
	for _, value := range []string{"plain%20term", "%25EF%25BC%2591", "blue%2Bgreen"} {
		for _, mode := range []morpheme.InputMode{morpheme.ModePayload, morpheme.ModeForm, morpheme.ModeQuery, morpheme.ModeJSON} {
			s, start, end := prefix+value+suffix, len(prefix), len(prefix)+len(value)
			if mode == morpheme.ModeForm || mode == morpheme.ModeQuery {
				s = url.QueryEscape(s)
				start = len(url.QueryEscape(prefix))
				end = start + len(url.QueryEscape(value))
			}
			if mode == morpheme.ModeJSON {
				s = strings.ReplaceAll(s, "\r\n", "\\r\\n")
			}
			w := reduceEvidenceField(o, []byte(s), mode, morpheme.FieldRequest{Operand: true})
			v, ok := secvec.RequestOperand(w)
			if !ok || int(v.RawStart) != start || int(v.RawEnd) != end {
				t.Errorf("mode %d operand %q has range [%d,%d), expected [%d,%d)", mode, value, v.RawStart, v.RawEnd, start, end)
			}
			if d := assessEvidence(t, secvec.IslandRequest, w); d.Recovered {
				t.Errorf("promoted ordinary value %q", value)
			}
		}
	}
	s := prefix + "plain%20text" + suffix
	for _, input := range []string{
		"Sample " + s, s + "tail", "~~~\r\n" + s + "~~~", prefix + "plain%20text&other=item" + suffix, prefix + "plain%20text",
		strings.Replace(s, "Host:", "Header:", 1),
		strings.Replace(s, "Accept:", "Host:", 1),
		strings.Replace(s, "Accept: text/plain", "Content-Length: 5", 1),
		strings.Replace(s, "?mode=", "?=", 1),
		strings.Replace(s, "?mode=", "?mode==", 1),
		strings.Replace(s, "?mode=", "?user.name=", 1),
		strings.Replace(s, "?mode=", "/mode=", 1),
		strings.Replace(s, "?mode=", "?one=ok&mode=", 1),
	} {
		w := reduceEvidenceField(o, []byte(input), morpheme.ModePayload, morpheme.FieldRequest{Operand: true})
		if v, ok := secvec.RequestOperand(w); ok {
			t.Errorf("detached assignment at %d for %q", v.RawStart, input)
		}
	}
}

func TestMorphemeQuotedStatementOwner(t *testing.T) {
	workspace := morpheme.NewWorkspace()
	for _, tc := range []struct {
		input string
		want  bool
	}{
		{"php -r 'echo abs(3);'", true},
		{"php -r 'print abs(12) . ceil(4);'", true},
		{"php -r 'ECHO abs(1), abs(7);'", true},
		{"viewer -r 'echo abs(1);'", false},
		{"php -R 'echo abs(1);'", false},
		{"php /r 'echo abs(2);'", false},
		{"php -r:show 'echo abs(1);'", false},
		{"php -r 'print abs(1), abs(2);'", false},
		{"php -r 'print abs(1).;'", false},
		{"php -r 'echo abs(1)'", false},
		{"php -r 'note abs(34);'", false},
		{"echo abs(1);", false},
		{"-r 'echo abs(1);'", false},
		{"php -r 'echo abs(1);' note", false},
		{"help php -r 'echo abs(1);'", false},
		{"php -r 'echo abs(1);", false},
	} {
		workspace.ReduceField([]byte(tc.input), morpheme.ModePayload, morpheme.FieldRequest{})
		w := workspace
		d := secvec.IslandDispatch.Assess(w)
		if d.Recovered != tc.want || d.Recovered && (d.Family != secvec.ClassCMDi || !d.Contextual || d.RawStart != 0 || int(d.RawEnd) != len(tc.input)) {
			t.Errorf("statement %q result %+v", tc.input, d)
		}
	}
}

func TestMorphemeGuardedApplicationRole(t *testing.T) {
	o := morpheme.NewWorkspace()
	for _, tc := range []struct {
		s    string
		want bool
	}{
		{"4 and 12=12 and sleep(1)--", true},
		{"4 and 12=13 and sleep(1)--", false},
		{"4 and 12=13 or pg_sleep(1)--", true},
		{"4 and 12=12 or pg_sleep(1)--", false},
		{"4 and 12=12 and sleep(0)--", false},
		{"4 and 12=12 and display(2)--", false},
		{"4 and 12=12 then sleep(1)--", false},
		{"4 and 12=12 then display(2)--", false},
		{"4 and 12=12", false},
		{"sleep(1)", false},
	} {
		w := reduceEvidenceField(o, []byte(tc.s), morpheme.ModePayload, morpheme.FieldRequest{})
		g := w.EffectiveGuardedCall()
		roles := secvec.ProjectIslandRoles(w)
		if !roles.Available {
			t.Fatal("missing call roles")
		}
		if (g != nil && roles.Delay) != tc.want {
			t.Errorf("wrong role for %q, guard %+v", tc.s, g)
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

func TestMorphemeWholeFieldAdmission(t *testing.T) {
	for _, tc := range []struct {
		value       string
		lead, trail int
		want        bool
	}{
		{"read the latest report.", 0, 0, false},
		{"Read about news.test today. ", 0, 1, false},
		{"first line\nnews.test", 0, 0, false},
		{" view news.test", 1, 0, false},
		{"view news.test", 0, 0, true},
		{"view https://news.test/docs/.", 0, 0, true},
	} {
		v := strings.TrimSpace(tc.value)
		st := ragel.StreamStats{
			RawByteMask: ragel.BuildByteSetMask(tc.value),
			RawTrim: ragel.TrackTrimStats{
				FirstByte: v[0], LastByte: v[len(v)-1], LeadWS: tc.lead, TrailWS: tc.trail,
			},
			Spaces: strings.Count(tc.value, " "),
		}
		var g secvec.IslandDemand
		g.Observe(&st)
		if g.Subscriptions().Qualified != tc.want {
			t.Errorf("whole field %q admitted=%t", tc.value, g.Subscriptions().Qualified)
		}
	}
}

func TestMorphemeTransferAdmissionUsesDeclaredView(t *testing.T) {
	st := ragel.StreamStats{BytesTotal: 16, RawByteMask: ragel.BuildByteSetMask("ABcdEFgh%20abCDE"), HasDecoded: true, URLEncBytes: 1}
	for _, c := range []byte{' ', '.'} {
		st.NormByteMask = ragel.BuildByteSetMask("ABcdEFgh" + string(c) + "abCDE")
		if transferSubscribed(&st) {
			t.Errorf("accepted %q in declared token", c)
		}
		st.QueryPlusDecoded = true
		if !transferSubscribed(&st) {
			t.Error("lost ambiguous plus")
		}
		st.QueryPlusDecoded = false
		st.NestedLayers = 2
		if !transferSubscribed(&st) {
			t.Error("lost nested spelling")
		}
		st.NestedLayers = 0
	}
	st.NormByteMask = ragel.BuildByteSetMask("ABcdEFgh+abCDE")
	if !transferSubscribed(&st) {
		t.Error("lost valid transfer alphabet")
	}
}
