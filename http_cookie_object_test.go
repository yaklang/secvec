//go:build minirehs_regions

package secvec

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/plans/cookie"
)

// The reference grammar supplies the unchanged lazy admission path, with
// no object facts from framing. No rule engine or external data is needed.
func unprojectedCookie(t testing.TB) *ragel.ListProgram {
	t.Helper()
	g, err := ragel.CompileListSchema(cookieplan.FieldSchema(true))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func cookieObjectWorkspace() *HTTPRegionWorkspace {
	w := new(HTTPRegionWorkspace)
	e := &payloadRulesEngine{}
	e.identifierWords = compileIdentifierPlan(&e.identRejectPairs)
	w.engine = e
	w.frame.batch.regions = &w.budget
	w.frame.batch.views = &w.views
	w.views.groups = make(map[httpGroup]httpGroupStats)
	return w
}

func testAdmitFramedCookieField(w *HTTPRegionWorkspace, index int, raw []byte) bool {
	fm := &w.views.fields[index]
	if fm.broken || fm.conflict || fm.truncated || fm.overflow || fm.noTrack {
		return false
	}
	f := w.frame.batch.slots[index]
	n := len(raw)
	if fm.identifier {
		if n == 0 || isFastZeroSignalIdentifier(f.loc, raw) {
			w.skipZeroSignalIdentifier(index, n)
			return true
		}
		return false
	}
	if n == 0 || n > 4096 {
		return n == 0
	}
	var exact *[2]uint64
	if fm.cookieProjection != 0 && f.loc == LocCookie && n == len(f.value) {
		exact = &w.views.cookieMask[fm.cookieProjection-1]
	}
	if n <= maxPendingDecimal && (raw[0]-'0' <= 9 || raw[0] == '-') && numberForms.CompilePresence(integerForm).Classify(raw, exact) != 0 {
		w.commitZeroSignalValue(index, n, uint8(DimNumericPurity+1), 1, nil, nil, nil)
		return true
	}
	if cleanDigest(raw, exact) && !hasACEDPrefix(raw) && !(n >= 8 && fm.cleanTransferHint(raw)) {
		w.commitZeroSignalValue(index, n, uint8(DimHashLike+1), 1, nil, nil, nil)
		return true
	}
	if n <= 23 && !fm.binding(f.name).affectsValue() && admitsIdentifier(raw, w.engine, false) && !(n >= 8 && fm.cleanTransferHint(raw)) {
		w.commitZeroSignalValue(index, n, uint8(DimAlphaIdentPurity+1), 1, nil, nil, nil)
		return true
	}
	if n >= 5 && n <= 2048 && !fm.binding(f.name).affectsValue() {
		var rm [4]uint64
		var haveMask bool
		if exact != nil {
			rm[0], rm[1] = exact[0], exact[1]
			foldPreScanMask(&rm)
			haveMask = true
		}
		// This test also drives the comparator without the subscribed
		// list grammar. Derive that reference directly in the test.
		if fm.wireForm == 0 || fm.cookieHead&cookieplan.HeadKnown == 0 && fm.cookieProjection != 0 {
			bits, mask := cookieplan.ScreenFields().ProjectSpelling(raw)
			fm.commitCookieForms(bits)
			if !haveMask {
				rm = mask
				foldPreScanMask(&rm)
				haveMask = true
			}
		}
		shapeResult := fielddecision.CookieAdmission(n, cookieFormFacts(fm.wireForm))
		if shapeResult == fielddecision.CookieIdentifier || shapeResult == fielddecision.CookieMap {
			shape, fit := uint8(DimAlphaIdentPurity+1), float32(0.22)
			if shapeResult == fielddecision.CookieMap {
				shape, fit = uint8(DimStructuredLike+1), 0.80
			}
			w.commitZeroSignalValue(index, n, shape, fit, nil, nil, nil)
			return true
		}
		if !haveMask {
			rm = computeBytePresenceMask(raw)
		}
		if (rm[2]|rm[3]) == 0 && (fm.cookieHead&cookieplan.Open != 0 && !maskHas(&rm, '%') || n >= 6 && fm.cookieHead&cookieplan.PercentOpen != 0) &&
			w.cookieRecordField(fm, 0, raw, &rm) {
			w.commitZeroSignalValue(index, n, uint8(DimStructuredLike+1), 0.80, nil, nil, nil)
			return true
		}
	}
	return false
}

func runCookieAdmission(w *HTTPRegionWorkspace, g *ragel.ListProgram, src []byte, s string) uint64 {
	w.budget = httpRegionBudget{screen: true}
	w.totals = httpFieldTotals{}
	w.projections.reset()
	w.projections.meta = nil
	clear(w.views.groups)
	w.views.fields = w.views.fields[:0]
	b := &w.frame.batch
	b.slots = b.slots[:0]
	b.stats = HTTPScanStats{}
	b.init()
	var names ragel.ListNames
	cur := g.Read(src)
	consumeCookiePairs(src, src, s, b, 24, &names, &cur)
	b.flushIdentifiers()
	var admitted uint64
	for i, raw := range b.rawSlices {
		if testAdmitFramedCookieField(w, i, raw) {
			admitted |= 1 << uint(i)
		}
	}
	return admitted
}

func TestCookieObjectAdmission(t *testing.T) {
	old := unprojectedCookie(t)
	a, b := cookieObjectWorkspace(), cookieObjectWorkspace()
	var known, passed, declined int
	for i, body := range []string{
		"%7B%22color%22%3A%22green%22%7D", "%7b%22color%22%3a%22sea%20green%22%7d",
		"%7B%22level%22%3A42%7D", "%7B%22style%22%3A%22a+b%2Bc%22%7D",
		"%7B%22color%22%3A%22t%6Fast%22%7D", "%7B%22section%22%3A%22Kids%22%7D",
		"%7B%22shade%22%3A%22moon%ZZ%22%7D", "%7B%22shade%22%3A%22moon%2",
		"%7B%22shade%22%3A%22%00%22%7D", "%7B%22note%22%3A%22%E9%9B%AA%22%7D",
		"%7B%22note%22%3A%22雪%22%7D", "%7B%22a%22%3A%5B%5D%7D", "%7B%22a%22%3A%22light%22%7D  ",
		"%257B%2522x%2522%253A1%257D", "%7B%22size%22%3A%22" + strings.Repeat("a", 2050) + "%22%7D",
	} {
		s := "theme=123; style=" + body
		src := []byte(s)
		x, y := runCookieAdmission(a, old, src, s), runCookieAdmission(b, cookieplan.ScreenFields(), src, s)
		if x != y || !reflect.DeepEqual(a.frame.batch.slots, b.frame.batch.slots) || !reflect.DeepEqual(a.frame.batch.stats, b.frame.batch.stats) ||
			!reflect.DeepEqual(a.totals, b.totals) {
			t.Fatalf("case %d changed framing or result %x/%x", i, x, y)
		}
		if y&2 != 0 {
			passed++
		} else {
			declined++
		}
		for j := range a.views.fields {
			left, right := a.views.fields[j], b.views.fields[j]
			if right.cookieObject != 0 {
				known++
			}
			// The reference grammar obtains its name roles lazily. Compare
			// that independent projection with the committed Cookie facts.
			if right.nameBinding == 0 {
				t.Fatalf("case %d field %d missing name facts", i, j)
			}
			left.binding(a.frame.batch.slots[j].name)
			left.cookieProjection, right.cookieProjection = 0, 0
			left.cookieObject, right.cookieObject = 0, 0
			// Only the projected grammar declares head outputs. Verify them
			// against the standalone spelling before comparing shared state.
			raw := b.frame.batch.rawSlices[j]
			expected := cookieLeadFacts(cookieplan.Windows().Classify(raw) >> 16)
			if extension := cookieplan.Forms().Classify(raw); extension>>16 != 0 {
				expected |= cookieLeadFacts(extension >> 16)
			}
			if right.cookieHead != 0 && right.cookieHead != expected {
				t.Fatalf("head projection %d/%d", i, j)
			}
			left.cookieHead, right.cookieHead = 0, 0
			if !reflect.DeepEqual(left, right) {
				t.Fatalf("case %d field %d changed metadata", i, j)
			}
			if left.pendingLayer != 0 {
				for _, plan := range []*ragel.PercentPlan{containerPlan, printableWirePlan, printableCookiePlan, uriTextPlan, formTextPlan} {
					l, lm, lo, lk := a.layers[left.pendingLayer-1].layer.Read(plan)
					r, rm, ro, rk := b.layers[right.pendingLayer-1].layer.Read(plan)
					if !bytes.Equal(l, r) || lm != rm || lo != ro || lk != rk {
						t.Fatalf("case %d lost projection", i)
					}
				}
			}
		}
	}
	if known == 0 || passed == 0 || declined == 0 {
		t.Fatal("missing activation or decision branches")
	}
	t.Logf("projected=%d admitted=%d declined=%d metadata=%d", known, passed, declined, reflect.TypeOf(httpFieldMeta{}).Size())
}

func TestCookieObjectWordDemand(t *testing.T) {
	old := unprojectedCookie(t)
	w := cookieObjectWorkspace()
	// A synthetic trigram distinguishes the two word activation cases.
	e := w.engine
	e.identRejectPairs[int(identCharIdxLUT['s'])*identStride+int(identCharIdxLUT['e'])] = 1 << identCharIdxLUT['a']
	e.identifierWords = compileIdentifierPlan(&e.identRejectPairs)
	for i, v := range []string{"sea", "sea%20green", "sea green", "%73ea%20green"} {
		s := "style=%7B%22color%22%3A%22" + v + "%22%7D"
		for _, g := range []*ragel.ListProgram{old, cookieplan.ScreenFields()} {
			got := runCookieAdmission(w, g, []byte(s), s)
			if (got != 0) != (i == 0) {
				t.Fatalf("case %d word evidence", i)
			}
		}
	}
}

func TestCookieObjectProjectionQuota(t *testing.T) {
	old := unprojectedCookie(t)
	a, b := cookieObjectWorkspace(), cookieObjectWorkspace()
	v := "style=%7B%22color%22%3A%22green%22%7D; "
	s := strings.Repeat(v, len(b.views.cookieMask)+1) + "theme=123456; other=%7B%22level%22%3A42%7D"
	src := []byte(s)
	x, y := runCookieAdmission(a, old, src, s), runCookieAdmission(b, cookieplan.ScreenFields(), src, s)
	if x != y || !reflect.DeepEqual(a.totals, b.totals) || !reflect.DeepEqual(a.frame.batch.stats, b.frame.batch.stats) {
		t.Fatal("projection budget changed decisions")
	}
	for j, m := range b.views.fields {
		prev := a.views.fields[j]
		if (j < len(b.views.cookieMask)) != (m.cookieObject != 0) ||
			m.shape != prev.shape || m.fit != prev.fit || m.risk != prev.risk || m.pendingLayer != prev.pendingLayer {
			t.Fatalf("aliased projection %d", j)
		}
	}
	if runCookieAdmission(b, cookieplan.ScreenFields(), []byte("theme=123456"), "theme=123456") != 1 || b.views.fields[0].cookieObject != 0 {
		t.Fatal("reused field retained object facts")
	}
}

func BenchmarkCookieObjectAdmission(b *testing.B) {
	old := unprojectedCookie(b)
	for _, tc := range []struct{ name, test string }{
		{"Record", "style=%7B%22color%22%3A%22green%22%2C%22display%22%3A%22compact%22%2C%22count%22%3A42%7D"},
		{"Space", "style=%7B%22color%22%3A%22bright%20green%22%2C%22display%22%3A%22compact%22%7D"},
		{"Mixed", "theme=123; style=%7B%22color%22%3A%22green%22%7D; view=456; preference=%7B%22size%22%3A24%7D; time=98765"},
		{"NumericMap", "style=%7B%22color%22%3A12%2C%22size%22%3A34%7D"},
		{"Ordinary", "theme=123; amount=345; screen=901; layout=6543; level=54321"},
	} {
		for _, plan := range []struct {
			name string
			g    *ragel.ListProgram
		}{{"Before", old}, {"After", cookieplan.ScreenFields()}} {
			b.Run(tc.name+"/"+plan.name, func(b *testing.B) {
				src := []byte(tc.test)
				w := cookieObjectWorkspace()
				want := runCookieAdmission(w, old, src, tc.test)
				if runCookieAdmission(w, plan.g, src, tc.test) != want {
					b.Fatal("admission mismatch")
				}
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if runCookieAdmission(w, plan.g, src, tc.test) != want {
						b.Fatal("unstable admission")
					}
				}
			})
		}
	}
}

func TestCookieValuePresenceAdmission(t *testing.T) {
	// Force exactly the same framing, first with complete wire masks and
	// then with all projection slots exhausted.
	a, b := cookieObjectWorkspace(), cookieObjectWorkspace()
	for _, value := range []string{
		"123456789", "-19820", "1-9820", "123+01", "12.40", "00000",
		strings.Repeat("dA", 16), strings.Repeat("Ba9F", 8), strings.Repeat("9G", 20),
		strings.Repeat("14bc", 16), "2af35cea-b940-4069-9dd2-8873ab56a5ea",
		"00%E4%BA%8C", "123四56", "0123456  ", strings.Repeat("9", 2049),
	} {
		src := "color=blue; entry=" + value + ";lang=en"
		read := func(w *HTTPRegionWorkspace, quota bool) uint64 {
			w.budget = httpRegionBudget{screen: true}
			w.totals = httpFieldTotals{}
			clear(w.views.groups)
			w.views.fields = w.views.fields[:0]
			p := &w.frame.batch
			p.slots = p.slots[:0]
			p.init()
			if quota {
				p.cookieProjections = uint8(len(p.views.cookieMask))
			}
			v := []byte(src)
			extractCookiePairs(v, v, src, p, 24)
			var accepted uint64
			for i, raw := range p.rawSlices {
				if testAdmitFramedCookieField(w, i, raw) {
					accepted |= 1 << uint(i)
				}
			}
			return accepted
		}
		x, y := read(a, false), read(b, true)
		if x != y || !reflect.DeepEqual(a.totals, b.totals) {
			t.Fatalf("wire classification changed at size %d", len(value))
		}
		if b.views.fields[1].cookieProjection != 0 || (len(value) == 32 && a.views.fields[1].cookieProjection == 0) {
			t.Fatal("missing projection contrast")
		}
	}
}
