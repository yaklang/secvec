//go:build minirehs_regions

package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans/cookie"
	"github.com/yaklang/secvec/vecplan"
)

func TestWireCookieConditionalForms(t *testing.T) {
	var lane admissionColumn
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
		flags, _ := cookieplan.ScreenFields().ProjectSpelling(raw)
		if got := fielddecision.CookieAdmission(len(raw), cookieFormFacts(uint16(flags)|formChecked)) == fielddecision.CookieMap; got != tc.mapOK {
			t.Errorf("numeric map %q got %t", raw, got)
		}
		for _, forms := range []uint16{0, formChecked | uint16(cookieplan.Forms().Classify(raw))} {
			c := httpFieldMeta{wireForm: forms}
			if got := lane.assignList(&c, 0, raw); got != tc.partsOK {
				t.Errorf("segment form %q/%x got %t", raw, forms, got)
			}
		}
	}
}

func TestCookieLabelCompletion(t *testing.T) {
	var lane admissionColumn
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
		x := lane.capture(&httpFieldMeta{}, raw, false, vecplan.LabelShapes())
		if got := x.typedLabel(); got != c.allowed {
			t.Errorf("label %q accepted=%v", c.text, got)
		}
		if strings.HasPrefix(c.text, "box.") && (!x.valid || x.width != len(raw)) {
			t.Fatal("missing committed word result")
		}
	}
}

func TestAdmissionWholeFieldProjection(t *testing.T) {
	var lane admissionColumn
	var m httpFieldMeta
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
		f := lane.capture(&m, b, false, vecplan.FieldAdmission())
		if (f.valid && f.forms&vecplan.IntegerField != 0) != tc.integer || (f.valid && f.forms&vecplan.DecimalField != 0) != tc.decimal {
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
		f := lane.capture(&m, b, false, vecplan.FieldAdmission())
		if f.identifier(LocPath) != tc.path || f.identifier(LocBody) != tc.normal {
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
		if got := vecplan.AddressForms().Classify(b)&3 == 1; got != tc.allowed {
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

func TestCookieListTransfer(t *testing.T) {
	var lanes [2]admissionColumn
	var fields [2]httpFieldMeta
	for i, text := range []string{"1234%7C5678", "9876%7c5432."} {
		m := &fields[i]
		raw := []byte(text)
		m.wireForm = formChecked | uint16(cookieplan.Forms().Classify(raw))
		if accepted := lanes[i].assignList(m, i, raw); accepted != (i == 0) {
			t.Fatalf("unexpected list acceptance at %d", i)
		}
		if m.pendingLayer != uint8(i+1) {
			t.Fatalf("missing committed view at %d", i)
		}
	}
	for i, want := range []string{"1234|5678", "9876|5432."} {
		projection, bound := lanes[i].projectionFor(&fields[i], printableColumn)
		if !bound {
			t.Fatalf("lost owner at %d", i)
		}
		v, _, ok, known := projection.Read(printableColumn)
		if !known || !ok || string(v) != want || &v[0] != &lanes[i].storage[0][0] {
			t.Fatalf("view was lost or replaced at %d", i)
		}
	}
	for i := range lanes {
		lanes[i].release()
	}
	for _, slot := range lanes {
		if slot.owner != nil || slot.used != 0 || slot.storage != ([3][4096]byte{}) {
			t.Fatal("borrowed cookie view survived release")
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
			var views httpParamViews
			raw := []byte("K=" + lead + strings.ToUpper(word) + "X; K=neutral; t=next----; K=section")
			cursor := cookieplan.ScreenFields().Read(raw)
			var pair ragel.ListEvent
			count := 0
			for cursor.Next(&pair, nil, false) {
				i := count
				count++
				m := views.cookieValueFacts(i, pair.ListPair)
				if pair.Equal < pair.Start || pair.Status != 0 || m.identifier || m.component != httpValueOnly {
					t.Fatalf("bad pair at %d", i)
				}
				v := raw[pair.Equal+1 : pair.End]
				mask := computeBytePresenceMask(v)
				bits, _ := fieldplan.PrototypeOnly().MatchesMasked(v, &mask)
				hit, known := m.prototypeRole()
				independent := false
				for _, term := range fieldplan.PrototypeTerms() {
					independent = independent || strings.Contains(strings.ToLower(string(v)), term)
				}
				if !known || hit != (bits&1 != 0) || hit != independent {
					t.Fatalf("key evidence %q %d", word, i)
				}
				if m.cookieProjection == 0 || views.cookieMask[m.cookieProjection-1] != pair.Value.Mask {
					t.Fatalf("missing alphabet %d", i)
				}
				if m.wireForm&formChecked != 0 && (m.wireForm&cookieplan.FormContainsKey != 0) != (bits&1 != 0) {
					t.Fatal("wire fact mismatch")
				}
			}
			if count != 4 {
				t.Fatalf("checked %d members", count)
			}
		}
	}
}

func TestCookieWireFormsRemainIndependentOfAlphabetCapacity(t *testing.T) {
	var views httpParamViews
	limit := len(views.cookieMask)
	raw := []byte(strings.Repeat("x=ordinary; ", limit) + "x=classLoader; x=cat; x=example; x=" + strings.Repeat("x", 2049))
	cursor := cookieplan.ScreenFields().Read(raw)
	var pair ragel.ListEvent
	checked := 0
	for cursor.Next(&pair, nil, false) {
		m := views.cookieValueFacts(checked, pair.ListPair)
		if pair.Equal < pair.Start || m.identifier || m.component != httpValueOnly {
			t.Fatalf("bad field at %d", checked)
		}
		v := raw[pair.Equal+1 : pair.End]
		if checked >= limit && m.cookieProjection != 0 {
			t.Fatal("stale alphabet identity")
		}
		if len(v) > 2048 {
			if m.wireForm != 0 {
				t.Fatal("committed beyond budget")
			}
		} else {
			forms, _ := cookieplan.ScreenFields().ProjectSpelling(v)
			if m.wireForm != formChecked|uint16(forms) {
				t.Fatalf("value %d lost its form", checked)
			}
			if key, known := m.prototypeRole(); !known || key != (checked == limit) {
				t.Fatalf("key identity %d", checked)
			}
		}
		checked++
	}
	if checked != limit+4 {
		t.Fatalf("checked %d values", checked)
	}
}
