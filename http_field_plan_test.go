//go:build minirehs_regions

package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans/cookie"
)

func TestNegotiationFieldRole(t *testing.T) {
	for _, c := range []struct {
		text        string
		media, lang bool
	}{
		{"application/json", true, false},
		{"text/html, application/xhtml+xml;q=0.95, */*;q=0.1", true, false},
		{"en-US, zh-CN;q=0.65, *;q=0", false, true},
		{"zh-Hant-TW", false, true},
		{"English", false, true},
		{"text/*;q=1.01", false, false},
		{"text/", false, false},
		{"image/*;", false, false},
		{"en-US,", false, false},
		{"application/json\n", false, false},
		{"\xfftext/html", false, false},
		{"", false, false},
	} {
		raw := []byte(c.text)
		var m httpFieldMeta
		var rm [4]uint64
		var have bool
		if m.acceptsNegotiation("accept", raw, &rm, &have) != c.media ||
			m.acceptsNegotiation("accept-language", raw, &rm, nil) != c.lang ||
			m.acceptsNegotiation("cookie", raw, &rm, nil) {
			t.Errorf("unexpected negotiation role for %q", c.text)
		}
		if rm != computeBytePresenceMask(raw) {
			t.Errorf("mask mismatch for %q", c.text)
		}
	}
}

func TestCookieWireForms(t *testing.T) {
	for _, c := range []struct {
		text  string
		valid bool
	}{
		{"GA1.1.123456.1700000000", true},
		{"GS2.2..123456", false},
		{"fb.12.345678", true},
		{`"abc_3=FF01-2"`, true},
		{`"abc_3=FF01-Z"`, false},
		{"ffff-01|abcd|111", true},
		{"ffff-01||abcd", false},
		{strings.Repeat("0", 41) + "|ab", false},
		{strings.Repeat("A", 18) + "%3fKEY%3D" + strings.Repeat("0", 16), true},
		{strings.Repeat("A", 18) + "?key=" + strings.Repeat("f", 65), false},
		{" " + strings.Repeat("A", 18) + "?key=" + strings.Repeat("0", 16), false},
		{strings.Repeat("a", 20) + "\x00ABC\ng", false},
	} {
		raw := []byte(c.text)
		var m httpFieldMeta
		flags, rm := cookieplan.ScreenFields().ProjectSpelling(raw)
		foldPreScanMask(&rm)
		m.rememberCookieRole(ragel.ListFormEvidence{Known: true, Flags: flags})
		m.selectCookieRole()
		if (fielddecision.CookieAdmission(len(raw), cookieFormFacts(m.wireForm)) == fielddecision.CookieIdentifier) != c.valid {
			t.Errorf("wrong shape for %q", c.text)
		}
		if rm != computeBytePresenceMask(raw) {
			t.Errorf("mask mismatch for %q", c.text)
		}
		if (fielddecision.CookieAdmission(len(raw), cookieFormFacts(m.wireForm)) == fielddecision.CookieIdentifier) != c.valid {
			t.Fatal("inconsistent cached facts")
		}
	}
}

// A final dot in natural text is evaluated after the whole field's
// separators are known. Supplying a mask early must not change this.
func TestHTTPWordFieldCompletion(t *testing.T) {
	for _, c := range []struct {
		text    string
		allowed bool
	}{
		{"simple flower.", true},
		{"simpleflower.", false},
		{"simple  flower..", false},
		{"simple flower", true},
	} {
		raw := []byte(c.text)
		var words httpWordFacts
		words.projectHTTPWords(raw, fieldplan.HTTPWords())
		ok := words.ok && words.pairs&fieldplan.PairRepeated == 0 && !(raw[len(raw)-1] == '.' && !maskHas(&words.mask, ' '))
		if ok != c.allowed {
			t.Errorf("caption %q word projection got %v, want %v", c.text, ok, c.allowed)
		}
	}
}

func TestCookieTokenTracks(t *testing.T) {
	id := strings.Repeat("a", 16)
	for _, tc := range []struct {
		value          string
		opaque, sensor bool
	}{
		{id, true, true},
		{id + "=~part==", true, true},
		{id + "=a", false, false},
		{id + "===~", false, false},
		{id + "~part==|" + id, false, true},
		{id + "~part===|" + id, false, false},
		{strings.Repeat("a", 15) + "~part==|" + id, false, false},
		{strings.Repeat("A", 65) + "~part==|" + id, false, false},
		{"P" + id, false, false},
		{id + ".", false, false},
	} {
		raw := []byte(tc.value)
		rm := computeBytePresenceMask(raw)
		var m httpFieldMeta
		bits, _ := cookieplan.ScreenFields().ProjectSpelling(raw)
		m.commitCookieForms(bits)
		if m.cookieWireTokenMeta(len(raw), &rm, false) != tc.opaque || m.cookieWireTokenMeta(len(raw), &rm, true) != tc.sensor {
			t.Fatalf("wrong token flags for %q", tc.value)
		}
		view := []byte(id + "=x")
		vm := computeBytePresenceMask(view)
		forms, _ := cookieplan.ScreenFields().ProjectSpelling(view)
		if decodedCookieToken(len(view), &vm, formChecked|uint16(forms)) || m.cookieWireTokenMeta(len(raw), &rm, true) != tc.sensor {
			t.Fatalf("decoded form changed wire evidence for %q", tc.value)
		}
	}
}

func TestWireCookieConditionalForms(t *testing.T) {
	var w HTTPRegionWorkspace
	w.engine = getRulesEngine()
	for _, tc := range []struct {
		wire           string
		mapOK, partsOK bool
	}{
		{`{"s":2,"i":[]}`, true, false},
		{"%7B%22n%22%3a002%2c%22x%22:%5b%5D%7d", true, false},
		{"%7B%22n%22:%5B]%7d", false, false},
		{"%7B%22x%22:%31%7D", false, false},
		{"%7B%22n%22:2,%7d", false, false},
		{"%7B%22n%22:12345678901234567%7d", false, false},
		{"%7B%22CONstructor%22:1%7D", false, false},
		{"1234%7C5678", false, true},
		{"1234%7c%2F5678", false, false},
		{"1234|5678%2f", false, true},
		{"1234|5678.", false, false},
		{"1234%7c5678%2f%2F", false, false},
		{"1234||5678", false, false},
	} {
		raw := []byte(tc.wire)
		mask := computeBytePresenceMask(raw)
		flags, _ := cookieplan.ScreenFields().ProjectSpelling(raw)
		if got := fielddecision.CookieAdmission(len(raw), cookieFormFacts(uint16(flags)|formChecked)) == fielddecision.CookieMap; got != tc.mapOK {
			t.Errorf("numeric map %q got %t", raw, got)
		}
		for _, forms := range []uint16{0, formChecked | uint16(cookieplan.Forms().Classify(raw))} {
			c := httpFieldMeta{wireForm: forms}
			if got := w.cookieListField(&c, 0, raw, &mask); got != tc.partsOK {
				t.Errorf("segment form %q/%x got %t", raw, forms, got)
			}
		}
	}
}

func TestCookieLabelCompletion(t *testing.T) {
	w := &HTTPRegionWorkspace{engine: getRulesEngine()}
	prefix := "FPID2.2." + strings.Repeat("a%2b", 6)
	signed := strings.Repeat("abc", 9) + "-1234567890-1."
	for _, c := range []struct {
		text    string
		allowed bool
	}{
		{"aaa-ice.pie", true},
		{"aaa-ice.PiE", false},
		{"aaa..box.net", false},
		{"box.net-uk", false},
		{prefix + "==%3d.1234567890", true},
		{prefix + "%3d==.1234567890", false},
		{prefix + "===%3d.12345678", false},
		{signed + strings.Repeat("x", 48), true},
		{signed + strings.Repeat("x", 45) + "..z", false},
		{"abc$google$_key:123455", true},
		{"abc$google$4key:123455", false},
		{"local#alpha:v2", true},
		{"httpX#alpha:v2", false},
		{"DatA:#alpha:v2", false},
		{"Phar:#alpha:v2", false},
		{"FiLe:#alpha:v2", false},
		{"FileA#alpha:v2", true},
		{"1234.22*1", true},
		{"123..22*1", false},
	} {
		raw := []byte(c.text)
		mask := computeBytePresenceMask(raw)
		var x httpWordFacts
		if got := x.cookieLabel(raw, &mask, w, &httpFieldMeta{}); got != c.allowed {
			t.Errorf("label %q accepted=%v", c.text, got)
		}
		if strings.HasPrefix(c.text, "box.") && !x.ready {
			t.Fatal("missing committed word result")
		}
	}
}

func TestAdmissionWholeFieldProjection(t *testing.T) {
	for _, tc := range []struct {
		text             string
		integer, decimal bool
	}{
		{"", false, false}, {"+0", true, true}, {"-001", true, true},
		{"-2.12345678", false, true}, {"-2.123456789", false, false},
		{"+1.1", false, false}, {"2.", false, false}, {"-.1", false, false},
		{strings.Repeat("7", 24), true, true}, {strings.Repeat("7", 25), false, false},
		{strings.Repeat("7", 19) + ".1", false, false},
	} {
		b := []byte(tc.text)
		if isStrictCleanNumericScalar(b) != tc.integer || cleanNumberLiteral(b) != tc.decimal {
			t.Errorf("number %q", b)
		}
	}
	for _, tc := range []struct {
		text         string
		normal, path bool
	}{
		{"image_001.png", true, false}, {"a.bc", true, false}, {"a..bc", false, false},
		{"a.b.", false, false}, {"a_b", true, true}, {"heading8", true, false},
		{"Prototype", false, false}, {"cPrototype", false, false}, {"nPrototype", true, false},
		{"n_Prototype", false, false}, {"a\x00b", false, false},
	} {
		b := []byte(tc.text)
		if isFastZeroSignalIdentifier(LocPath, b) != tc.path || isFastZeroSignalIdentifier(LocBody, b) != tc.normal {
			t.Errorf("identifier %q", b)
		}
	}
	for _, tc := range []struct {
		text    string
		allowed bool
	}{
		{"a@b.co", true}, {"dev+alias@org.test", true}, {"u@domain.internal", false},
		{"u@domain.PHp", false}, {"u@domain.a", false}, {"u@x..test", false},
		{"+u@a.co", false}, {"_@x.test", true}, {"end.@x.test", false},
	} {
		b := []byte(tc.text)
		m := computeBytePresenceMask(b)
		if got := isStrictCleanEmailAddr(b, &m); got != tc.allowed {
			t.Errorf("address %q", b)
		}
	}
	if f := extensionClasses([]byte("JsPx")); f&(fieldplan.ExtExec|fieldplan.ExtPrimary|fieldplan.ExtTail) != fieldplan.ExtExec|fieldplan.ExtPrimary|fieldplan.ExtTail {
		t.Fatalf("lost overlapping roles %x", f)
	}
	if hasTailExecExt([]byte("php")) || !hasTailExecExt([]byte("xPHP")) || hasTailPrimaryScriptExt([]byte("xPHP")) ||
		!hasTailPrimaryScriptExt([]byte("x.PHP")) || tailSafeExtDot([]byte("x.PnG")) != 1 || tailSafeExtDot([]byte("xPnG")) != -1 {
		t.Fatal("terminal and dotted evidence conflated")
	}
}

func TestBrowserWireRoleAndVeto(t *testing.T) {
	for _, c := range []struct {
		text              string
		hint, short, want bool
	}{
		{"Mozilla/5.0 (Tablet; OS:4.2) Product/1.0 (EN)", false, false, true},
		{"Mozilla/5.0 (Tablet; OS:4.2) (x (y))", false, false, false},
		{"Mozilla/5.0 (Test) Product; Ver 2", false, false, false},
		{"Mozilla/5.0 (Test;, Detail) Product/1.0", false, false, false},
		{"Mozilla/5.0 (InCOMPATIBLE) Product/1.0", false, false, false},
		{"Mozilla/5.0 (Tablet; OS) Product/1.0\xff", false, false, false},
		{`"Example";v="2", "Other/Client";v="3"`, true, false, true},
		{`"One/2","Two/3"`, true, false, false},
		{`"One"2"`, true, false, false},
		{`"One.."`, true, false, false},
		{"?1", true, true, true}, {"?1", true, false, false},
	} {
		raw := []byte(c.text)
		var m, n httpFieldMeta
		var mask [4]uint64
		have := false
		class := productForms
		if c.hint {
			class = hintForms
		}
		m.wireFacts(class, raw, &mask, &have, nil)
		accept := func(p *httpFieldMeta) bool {
			if c.hint {
				return p.clientHint(raw, c.short)
			}
			return p.userAgent(raw)
		}
		if !have || mask != computeBytePresenceMask(raw) || accept(&m) != c.want || accept(&n) != c.want {
			t.Errorf("wire facts mismatch for %q", c.text)
		}
	}
}

func TestCookieLabelGrammar(t *testing.T) {
	for _, c := range []struct {
		text string
		want bool
	}{
		{"gabc$z", true}, {"_012$1$g", true}, {"$g1234", false}, {"abcde$", false},
		{"aaa$$a", false}, {"_012$Z", false}, {"abc.$b", false}, {"ab$z|c", false},
		{strings.Repeat("f", 95) + "$2", false},
	} {
		raw := []byte(c.text)
		var m httpFieldMeta
		mask := computeBytePresenceMask(raw)
		bits, _ := cookieplan.ScreenFields().ProjectSpelling(raw)
		m.commitCookieForms(bits)
		if m.dollarCookieMeta(len(raw), &mask) != c.want {
			t.Errorf("%q", c.text)
		}
		m.component = httpPair
		if m.dollarCookieMeta(len(raw), &mask) {
			t.Fatal("value role borrowed by pair")
		}
	}
}

func TestLabelOwnersAndDelimiters(t *testing.T) {
	var v fieldProjections
	for _, tc := range []struct {
		text                        string
		decoded, interior, word, ok bool
	}{
		{"abc$z;D", false, false, true, true},
		{"name (Local Time);1", true, false, true, false},
		{"a;B$_poST_v2", false, true, false, true},
		{"abc (UTC)", true, true, true, true},
	} {
		for pass := 0; pass < 2; pass++ {
			s := v.labelSyntax([]byte(tc.text), tc.decoded, tc.interior)
			if s.dollar() != tc.word || (s&labelParentheses != 0 && s&labelBadSeparator == 0) != tc.ok {
				t.Fatalf("label %q pass %d bits %x", tc.text, pass, s)
			}
		}
	}
	v.reset()
	if v.labelSyntax([]byte("Z$"), false, false).dollar() {
		t.Fatal("previous field retained")
	}
	for _, s := range []string{"$_Get", "A$ifS", "$_server", "a$$", "$@abc", "$é"} {
		if (*fieldProjections)(nil).labelSyntax([]byte(s), false, false).dollar() {
			t.Errorf("unexpected suffix in %q", s)
		}
	}
	for _, s := range []string{"é$a", "$_alpha", "$A9$2", "A$0"} {
		if !(*fieldProjections)(nil).labelSyntax([]byte(s), false, false).dollar() {
			t.Errorf("missing suffix in %q", s)
		}
	}
}

func TestCookieListTransfer(t *testing.T) {
	w := &HTTPRegionWorkspace{engine: getRulesEngine()}
	defer w.Close()
	var fields [2]httpFieldMeta
	for i, text := range []string{"1234%7C5678", "9876%7c5432."} {
		m := &fields[i]
		raw := []byte(text)
		m.wireForm = formChecked | uint16(cookieplan.Forms().Classify(raw))
		mask := computeBytePresenceMask(raw)
		if accepted := w.cookieListField(m, i, raw, &mask); accepted != (i == 0) {
			t.Fatalf("unexpected list acceptance at %d", i)
		}
		if m.pendingLayer != uint8(i+1) {
			t.Fatalf("missing committed view at %d", i)
		}
	}
	for i, want := range []string{"1234|5678", "9876|5432."} {
		projection := &w.fieldViews(&fields[i]).lane[0]
		v, _, ok, known := projection.Read(printableCookiePlan)
		if !known || !ok || string(v) != want || &v[0] != &w.layers[i].data[0] {
			t.Fatalf("view was lost or replaced at %d", i)
		}
	}
	w.releaseInput()
	for _, slot := range w.layers[:2] {
		if slot.owner != nil || slot.used != 0 || slot.data[0] != 0 {
			t.Fatal("borrowed cookie view survived release")
		}
	}
}

func TestClientHintListFieldAndChunkBoundaries(t *testing.T) {
	for _, tc := range []struct {
		value string
		ok    bool
	}{
		{"ABC;12", true}, {"ab;1", false}, {"ab;1|de;2", true},
		{"abc.123: beta;2.0|XYZ;11", true}, {"ABC.;1", true},
		{"a;1234", false}, {"_ABC;1", false}, {"AB ;123", false},
		{"ABC;12|", false}, {"ABC;1..2", false}, {"ABC;1.", false},
		{"A--B;2", false}, {"A..B;2", false}, {"aConstructor;2", false},
		{strings.Repeat("C", 48) + ";" + strings.Repeat("1", 32), true},
		{strings.Repeat("C", 49) + ";12", false}, {"ABC;" + strings.Repeat("3", 33), false},
		{"Cloud;1|trail;2|abc;4", true}, {"Cloud;1||trail;2", false},
	} {
		b := []byte(tc.value)
		m := computeBytePresenceMask(b)
		if got := isStrictCleanClientHintBrandList(b, &m); got != tc.ok {
			t.Fatalf("list %q accepted=%v", tc.value, got)
		}
		for i := 0; i <= len(b); i++ {
			r := clientBrandList.Start(nil)
			r.Feed(b[:i], false, nil)
			ok := r.Feed(b[i:], true, nil) == 0 && len(b) >= 6 && r.Forms == 1 && r.Classes&(textRepeated|textPrototype) == 0
			if ok != tc.ok {
				t.Fatalf("list %q split %d accepted=%v", tc.value, i, ok)
			}
		}
	}
}
func TestWebRefererFieldIdentity(t *testing.T) {
	for _, v := range []struct {
		s      string
		prefix uint16
	}{
		{"https://", 2}, {"https://site.example/", 2}, {"http://", 1}, {"HTTP://site.example/", 0}, {" https://abc", 0}, {"hTtps://", 0}, {"https:/", 0},
	} {
		m := httpFieldMeta{headerRef: 1, wireForm: formChecked | webPrefix(unsafeStrBytes(v.s))}
		raw := unsafeStrBytes(v.s)
		if webPrefix(raw) != v.prefix || m.referencePage() != (v.prefix != 0) {
			t.Errorf("wrong scheme for %q", v.s)
		}
		other := httpFieldMeta{headerRef: 2, wireForm: formChecked | webPrefix([]byte("unrelated"))}
		secure := httpFieldMeta{headerRef: 3, wireForm: formChecked | webPrefix([]byte("https://"))}
		unbound, derived := secure, secure
		unbound.headerRef = 0
		derived.unfolded = true
		if other.referencePage() || !secure.referencePage() || derived.referencePage() || unbound.referencePage() {
			t.Errorf("mixed views for %q", v.s)
		}
		if m.referencePage() != (v.prefix != 0) {
			t.Errorf("changed prefix for %q", v.s)
		}
	}
}

func TestCookieProjectedKey(t *testing.T) {
	for _, word := range []string{"class.", "classLoader", "Constructor", "prototype", "__proto__", "brackets[]", "almost-Prototyp", "catalogue"} {
		for _, lead := range []string{"", "G", "%7B%22", "a ", "x~y1", "~A%25", "%25", "tag-"} {
			b := &httpParamBatch{regions: &httpRegionBudget{screen: true}, views: &httpParamViews{}}
			b.init()
			raw := []byte("K=" + lead + strings.ToUpper(word) + "X; K=neutral; t=next----; K=section")
			extractCookiePairs(raw, nil, "", b, 24)
			b.flushIdentifiers()
			for i, m := range b.views.fields {
				if m.identifier || m.component != httpValueOnly {
					continue
				}
				v := b.rawSlices[i]
				mask := computeBytePresenceMask(v)
				bits, _ := fieldplan.PrototypeOnly().MatchesMasked(v, &mask)
				if m.cookieContainsKey(v, &mask, false) != (bits&1 != 0) || m.cookieContainsKey(v, &mask, true) != hasPrototypeBytesFoldMasked(v, &mask) {
					t.Fatalf("key evidence %q %d", word, i)
				}
				if m.cookieProjection == 0 {
					continue
				}
				if m.wireForm&formChecked != 0 && (m.wireForm&cookieplan.FormContainsKey != 0) != (bits&1 != 0) {
					t.Fatal("wire fact mismatch")
				}
			}
		}
	}
}

func TestCookieRoleWindowIdentity(t *testing.T) {
	for _, start := range []string{"P", "PD", "BaH", "BAh", "_wE", "UEs", "TVq", "Tzo", "f0V", "YTo", "Czo", "YTO", "Ro0a", "ac:ed", "ac ed", "ac-ed", "eyJ", "-", "/", "g", "G", "y", "r", "p", "%7B%22"} {
		for _, length := range []int{16, 257, 258, 262, 263, 2048, 2049} {
			b := []byte(start + strings.Repeat("z", length-len(start)))
			if len(b) > 257 {
				b[257] = 'u'
			}
			raw := append([]byte("k="), b...)
			cur := cookieplan.ScreenFields().Read(raw)
			var e ragel.ListEvent
			if !cur.Next(&e, nil, false) {
				t.Fatal("missing value")
			}
			if length > 2048 {
				if e.Value.FormsKnown {
					t.Fatal("partial classification")
				}
				continue
			}
			classes, _ := cookieplan.ScreenFields().ProjectSpelling(b)
			if !e.Value.FormsKnown || e.Value.Forms != classes {
				t.Fatalf("scope %d", length)
			}
			expected := hasMagicB64OrSerLead(b) || hasCaseSensitiveB64Magic(b)
			flags := uint16(classes)
			if (flags&cookieplan.FormTransferPrefix != 0) != expected || (flags&cookieplan.FormExcludedPosition != 0) != (length > 257) ||
				(flags&cookieplan.FormObjectHead != 0) != (b[0] == '%') {
				t.Fatalf("window mismatch %s %d %x", start, length, flags)
			}
			veto := b[0] == '/' || b[0] == '-' || b[0] == 'P' || b[0]|32 == 'g' || b[0]|32 == 'y' || b[0]|32 == 'r'
			if (flags&cookieplan.FormExcludedHead != 0) != veto {
				t.Fatalf("prefix mismatch %s", start)
			}
		}
	}
}

func TestCookieWireFormsRemainIndependentOfAlphabetCapacity(t *testing.T) {
	b := &httpParamBatch{regions: &httpRegionBudget{screen: true}, views: &httpParamViews{}}
	b.init()
	limit := len(b.views.cookieMask)
	raw := []byte(strings.Repeat("x=ordinary; ", limit) + "x=classLoader; x=cat; x=example; x=" + strings.Repeat("x", 2049))
	extractCookiePairs(raw, nil, "", b, limit+12)
	b.flushIdentifiers()
	checked := 0
	for i, m := range b.views.fields {
		if m.component != httpValueOnly || m.identifier {
			continue
		}
		v := b.rawSlices[i]
		if checked >= limit && m.cookieProjection != 0 {
			t.Fatal("stale alphabet identity")
		}
		if len(v) > 2048 {
			if m.wireForm != 0 {
				t.Fatal("committed beyond budget")
			}
		} else {
			forms, mask := cookieplan.ScreenFields().ProjectSpelling(v)
			if m.wireForm != formChecked|uint16(forms) {
				t.Fatalf("value %d lost its form", checked)
			}
			if m.cookieContainsKey(v, &mask, false) != (checked == limit) {
				t.Fatalf("key identity %d", checked)
			}
		}
		checked++
	}
	if checked != limit+4 {
		t.Fatalf("checked %d values", checked)
	}
}
