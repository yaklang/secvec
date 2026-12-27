//go:build minirehs_regions

package secvec

import (
	"encoding/base64"
	"math/rand"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
)

// Independent byte-reading oracle for the old value consumer. Only
// synthetic record strings constructed by these tests reach this function.
func oldRecordValue(v []byte, f ragel.RecordString, spaces bool) bool {
	n := len(v)
	if n >= 4 && f.Prefixes&(1<<recPrefixTransfer) != 0 {
		return false
	}
	if f.Tags&recDot != 0 && (f.Repeated&recDot != 0 || !f.Element && v[0] == '.' || v[n-1] == '.' || hasTailExecExt(v)) {
		return false
	}
	if !f.Element && f.Tags&recRich == 0 {
		return n <= 128 && (spaces || !ragel.Base64WordPreview(v, f.Tags))
	}
	if n > 512 || n >= 4 && f.Prefixes&(1<<recPrefixProtocol) != 0 || f.Repeated&recHyphen != 0 || f.RepeatedAgain&recSlash != 0 {
		return false
	}
	if f.Tags&recSlash == 0 || n <= 1 || f.Prefixes&(1<<recPrefixHTTP) != 0 {
		return true
	}
	if f.Repeated&recSlash != 0 {
		return false
	}
	m := f.Mask
	foldPreScanMask(&m)
	return uploadFilenameMasked(v, false, &m).family == "" && fieldResourcePathProofMasked(v, "", &m).family == ""
}

func oldRecordRoles(view []byte, spaces bool) byte {
	n := len(view)
	if n < 2 || n > 4096 || !(view[0] == '{' && view[n-1] == '}' || view[0] == '[' && view[n-1] == ']') {
		return checkedRecordRoles
	}
	p := fieldRecordPlans[0]
	if spaces {
		p = fieldRecordPlans[1]
	}
	r := p.Read(view)
	var v ragel.RecordString
	for r.Next(&v) {
		if !oldRecordValue(view[v.Start:v.End], v, spaces) {
			return checkedRecordRoles
		}
	}
	form := recordAny
	if !r.HasRootScalar() {
		form |= recordObjectList
		if view[0] == '{' && n >= 7 {
			form |= recordObject
		}
	}
	roles := checkedRecordRoles
	profiles := r.AcceptedProfiles()
	if profiles&1 != 0 && (spaces || view[0] != '{' || n <= 1536) {
		roles |= form
	}
	if profiles&2 != 0 {
		roles |= form << 4
	}
	return roles
}

func TestRecordTextRolesDifferential(t *testing.T) {
	cases := 0
	check := func(raw string) {
		t.Helper()
		cases++
		view := []byte(raw)
		for _, spaces := range []bool{false, true} {
			want := oldRecordRoles(view, spaces)
			if got := fieldRecordRoles(view, spaces); got != want {
				t.Fatalf("case %d width %d spaces=%t got %x want %x", cases, len(view), spaces, got, want)
			}
		}
	}
	for _, s := range []string{
		"", "{}", "[]", "{",
		"[", "{ }", "[] ", "[1,2,]",
		"[\"a;b\"]", "{\"a\":\"one\",\"A\":\"two\"}", "{\"name\":\"open}", "{\"a.b\":\"list/leaf\"}",
		"{\"name\":\"winter\",\"more\":[\"a/b\",\"plain\",\"C.d\"]}", "[{\"a\":\"1.0\"},{\"a\":\"/docs/leaf\"}]", "{\"a\":\"ok\",\"more\":falsex}",
	} {
		check(s)
	}
	value := func(s string) {
		check("{\"note\":\"" + s + "\"}")
		check("[\"" + s + "\"]")
	}
	for _, s := range []string{
		"", ".", "a.", ".note",
		"part.one", "chapter..end", "a.b.c", "readMe.TxT",
		"abc__book", "notes/review", "/photos/June.jpg", "dir/.leaf",
		"2019/02/15", "first/second/", "shelf/a.b.txt", "part.one/book.md",
		"item/a:b", "a/b?month=may", "page 3/4", "blue/green~",
		"a/b-c", "text ./file.txt", "a/b;c", "a/b|c",
		"a//b", "a//b//c", "a/b--c", "书页",
	} {
		value(s)
	}
	for _, n := range []int{15, 16, 17, 23, 24, 25, 63, 64, 65, 95, 96, 97, 127, 128, 129, 199, 200, 201, 511, 512, 513} {
		value(strings.Repeat("N", n))
		value("a/" + strings.Repeat("X", n-2))
		value(base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("reading club ", 1+n/13)[:n])))
	}
	for _, n := range []int{24, 25, 26} {
		value(strings.Repeat("q/", n) + strings.Repeat("read", 46))
		value(strings.Repeat("q/", n) + strings.Repeat("read", 46) + "/")
	}
	for _, n := range []int{63, 64, 65} {
		value(strings.Repeat("lane/", 30) + strings.Repeat("Qq", 33)[:n])
		value(strings.Repeat("lane/", 30) + strings.Repeat("Qq", 33)[:n] + "/a")
	}
	for _, n := range []int{1535, 1536, 1537, 4095, 4096, 4097} {
		s := "{\"notes\":["
		for n-len(s) > 104 {
			s += "\"" + strings.Repeat("z", 98) + "\","
		}
		check(s + "\"" + strings.Repeat("z", n-len(s)-4) + "\"]}")
	}
	rng := rand.New(rand.NewSource(44))
	parts := []string{"book", "tea", "Blue", "day1", "page", "03", "Cat", "Id", "photo", "one", "txt", "png", "v3", "_", "-", "~", " ", ".", "/", "/", ":", "=", "?", ",", ";", "|"}
	for i := 0; i < 650; i++ {
		var s strings.Builder
		for j := 0; j < 1+i%26; j++ {
			s.WriteString(parts[rng.Intn(len(parts))])
		}
		value(s.String())
	}
	t.Logf("%d synthetic records checked in both profiles", cases)
}

func TestRecordTextDelegation(t *testing.T) {
	for i, tc := range []struct {
		value string
		want  fielddecision.RecordCheck
	}{
		{"book", 0}, {"2001/02/03", 0}, {"folder/ReadMe.TXT", 0}, {"/a.jpg", 0}, {"/docs/images/May.png", 0},
		{"review/photo.v2.jpg", 0}, {"note one/page", fielddecision.RecordResource},
		{"note one/page.txt", fielddecision.RecordResource | fielddecision.RecordFilename},
	} {
		data := []byte("{\"name\":\"" + tc.value + "\"}")
		r := fieldRecordPlans[1].Read(data)
		var f ragel.RecordString
		var x ragel.RecordTextFacts
		if !r.NextText(&f, &x) || recordStringChecks(&f, &x) != tc.want || r.NextText(&f, &x) || !r.Accepted() {
			t.Fatalf("incorrect projection or verification scope at %d", i)
		}
	}
}

func TestRecordTextRoleReuse(t *testing.T) {
	raw := []byte("{\"shelf.name\":\"notes/readme.TXT\"}")
	norm := []byte("[\"blue\",\"green\"]")
	run := func() {
		var m httpFieldMeta
		if !m.recordForm(raw, false, true, recordObject) || m.recordForm(raw, false, false, recordAny) || !m.recordForm(norm, true, false, recordAny) || m.recordForm(norm, true, true, recordObjectList) {
			t.Fatal("cross-role or cross-view reuse")
		}
		if m.rawRecord != fieldRecordRoles(raw, true) || m.normRecord != fieldRecordRoles(norm, true) {
			t.Fatal("slot mismatch")
		}
	}
	if n := testing.AllocsPerRun(20, run); n != 0 {
		t.Fatalf("allocations %g", n)
	}
}
