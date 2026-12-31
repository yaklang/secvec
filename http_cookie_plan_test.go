package secvec

import (
	"fmt"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans/cookie"
	"github.com/yaklang/secvec/vecplan"
)

func TestCookieFieldSeparation(t *testing.T) {
	b := &httpParamBatch{regions: &httpRegionBudget{screen: true}, views: &httpParamViews{}}
	b.init()
	var index ragel.ListNames
	first := " id=a+b%3Bc==; id=2; ID=3; x=\"a;b\"; =z; p.Upper=live; constructor=1"
	buf := []byte(first)
	c := cookieplan.RankedFields(true).Read(buf)
	rows := testCookieRows{batch: b}
	_, anomaly := rows.collect(buf, &index, &c)
	if anomaly || b.stats.CookieDuplicates != 1 || b.stats.CookieAnomalies != 1 || b.stats.CookieFragments != 2 {
		t.Fatalf("bad counts %+v", b.stats)
	}
	if string(rows.operands[0]) != "a+b%3Bc==" || b.slots[0].value != "a+b%3Bc==" ||
		string(rows.operands[len(rows.operands)-1]) != "constructor=1" || b.views.fields[len(b.views.fields)-1].component != httpPair {
		t.Fatal("changed cookie spelling or key role")
	}
	if len(rows.names) != 1 || rows.names[0].name != "p.Upper" {
		t.Fatal("identifier mismatch")
	}
	_, anomaly = collectTestMembers(b, []byte("id=4; Location: example"), &index, false)
	if !anomaly || b.stats.CookieDuplicates != 2 || b.stats.CookieFragments != 3 {
		t.Fatal("across field index")
	}
	index.Reset()
	collectTestMembers(b, []byte("id=5"), &index, false)
	if b.stats.CookieDuplicates != 2 {
		t.Fatal("duplicate leaked to next request")
	}
}

func TestCookieFieldIndexDoesNotLimitFraming(t *testing.T) {
	b := &httpParamBatch{regions: &httpRegionBudget{screen: true}, views: &httpParamViews{}}
	b.init()
	var raw strings.Builder
	for i := 0; i < 75; i++ {
		fmt.Fprintf(&raw, "field%d=abcdefgh; ", i)
	}
	n, _ := collectTestMembers(b, []byte(raw.String()), nil, false)
	if n != 75 || !b.stats.CookieNamesIncomplete || b.stats.CookieFragments != 0 || len(b.slots) != 75 || b.stats.Incomplete {
		t.Fatalf("n=%d slots=%d stats=%+v", n, len(b.slots), b.stats)
	}
	for i, m := range b.views.fields {
		if i >= len(b.views.cookieMask) && m.cookieProjection != 0 {
			t.Fatal("stale facts after capacity")
		}
	}
}

func TestCookieValueStamp(t *testing.T) {
	for _, body := range []string{"opaque0123", "word%2Bword", "abcd+word", strings.Repeat("N", 345), strings.Repeat("y", 2080), "中文文字", "field==", "alpha   "} {
		s := "K=" + body + "; K2=safe=+==; abc.AAA=valid"
		b := &httpParamBatch{regions: &httpRegionBudget{screen: true}, views: &httpParamViews{}}
		b.init()
		var operands [][]byte
		collectTestMembers(b, []byte(s), nil, true, &operands)
		for i, m := range b.views.fields {
			if m.cookieProjection == 0 {
				continue
			}
			if m.identifier || m.component != httpValueOnly {
				t.Fatal("unrelated projection")
			}
			classes, mask := cookieplan.Forms().ClassifyWithMask(operands[i])
			classes |= cookieplan.Windows().Classify(operands[i])
			if bits, _ := fieldplan.PrototypeOnly().Matches(operands[i]); bits&1 != 0 {
				classes |= uint64(cookieplan.FormContainsKey)
			}
			if p := b.views.cookieMask[m.cookieProjection-1]; p[0] != mask[0] || p[1] != mask[1] {
				t.Fatal("wrong raw mask")
			}
			if m.wireForm != 0 && m.wireForm != formChecked|uint16(classes) {
				t.Fatal("wrong role forms")
			}
		}
	}
}

func TestCookieAssignmentDoesNotUseNeighbourLength(t *testing.T) {
	for _, tail := range []string{"", "; next=" + strings.Repeat("word", 20)} {
		b := &httpParamBatch{regions: &httpRegionBudget{screen: true}, views: &httpParamViews{}}
		b.init()
		collectTestMembers(b, []byte("k=%7B%22onx=blue%7D"+tail), nil, false)
		if b.views.fields[0].eventCandidate {
			t.Fatal("short field borrowed length from its neighbour")
		}
	}
}

// TestCookieGrammarRoleParity compares the compiled role with the legacy
// terminal predicate on complete, unassigned fragments. A name, a value
// and the first unkeyed fragment have different meanings.
func TestCookieGrammarRoleParity(t *testing.T) {
	for _, s := range []string{
		"whoami", "WhoAmI", "printenv", "id", "preview", "foo bar", "foo\tbar", "whoami=note", "name=whoami",
		"    whoami    ", "a%3Bwhoami", "literal%20word", "plain\t", "=value", "ID", "a\x00b", strings.Repeat("long text ", 60),
	} {
		for _, prefix := range []string{"", "; ", "a=v; ", " ; ; "} {
			raw := []byte(prefix + s + ";tail=untouched")
			cur := cookieplan.ScreenFields().Read(raw)
			var ev ragel.ListEvent
			for cur.Next(&ev, nil, false) {
				chunk := raw[ev.Start:ev.End]
				expected := !ev.First && ev.Equal < 0 && fragmentReference(chunk)
				actual := cookieFragmentPlan(&ev) == fielddecision.OperandPresent
				if actual != expected || (ev.First || ev.Equal >= 0) && ev.Has(cookieplan.Terminal) {
					t.Fatalf("bad declaration at [%d,%d) for %q", ev.Start, ev.End, raw)
				}
			}
		}
	}
}

// Check committed roles before the first value observer runs. A bare
// fragment has no raw name, even next to an identically spelled pair.
func TestCookieNameRolesBeforeAdmission(t *testing.T) {
	for _, key := range []string{"next", "GOTO", "Success-To", "image", "content", "Content", "meta.@type", "meta.@Type", "ab[PROTOTYPE][", "__PROTO__", "__PROTO__x", "prototypeConstructor", "nex\xffT", "a.class.module.classLoader.field", "Target_UrL", "p.Upper"} {
		raw := []byte(key + "=1; " + key + "; ok=two; " + key + "=3")
		b := &httpParamBatch{regions: &httpRegionBudget{screen: true}, views: &httpParamViews{}}
		b.init()
		collectTestMembers(b, raw, nil, true)
		if len(b.slots) < 4 {
			t.Fatalf("missing fields for %q", key)
		}
		for i, slot := range b.slots {
			m := &b.views.fields[i]
			if i == 1 {
				if m.nameBinding != 0 || m.nameUses != 0 {
					t.Fatalf("fragment borrowed key evidence for %q", key)
				}
				continue
			}
			want, uses := bindingRole(vecplan.FieldBinding(slot.name)), keyUses(fieldplan.NameForms().Classify([]byte(slot.name)))
			if m.nameBinding != want || m.nameUses != uses {
				t.Fatalf("%q index %d: got (%x,%x) want (%x,%x)", key, i, m.nameBinding, m.nameUses, want, uses)
			}
		}
	}
}
