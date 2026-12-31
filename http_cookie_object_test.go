//go:build minirehs_regions

package secvec

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/plans/cookie"
	"github.com/yaklang/secvec/vecplan"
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

type testLayerFacts struct {
	data           []byte
	mask           [4]uint64
	allowed, known bool
}
type objectCase struct {
	operands [][]byte
	HTTPRegionWorkspace
	words  fieldplan.Trigrams
	layers [64][5]testLayerFacts
}

func cookieObjectWorkspace() *objectCase {
	w := new(objectCase)
	w.frame.batch.regions = &w.budget
	w.frame.batch.views = &w.views
	w.views.groups = make(map[httpGroup]httpGroupStats)
	return w
}

var objectTextReference = vecplan.CompileAdmissionText(vecplan.AdmissionRecord, fieldplan.CompileWireForms("(?s:.* .*)"))
var cookieTransportReference = ragel.CompilePercentPlan(ragel.PercentOptions{AllowMalformed: true, PlusAsSpace: true, EscapedPlusAsSpace: true})
var printableCookieReference = ragel.CompilePercentPlan(ragel.PercentOptions{PlusAsSpace: true, EscapedPlusAsSpace: true, Reject: [4]uint64{0xffffffff, 1 << 63, ^uint64(0), ^uint64(0)}})
var printableObjectReference = ragel.CompilePercentPlan(ragel.PercentOptions{Reject: [4]uint64{0xffffffff, 1 << 63, ^uint64(0), ^uint64(0)}})

// An independent column observer validates every transport policy, even
// when the list did not subscribe to value facts or exhausted its quota.
func (w *objectCase) referenceViews(i int, raw []byte) (record bool, spaces, blocked bool) {
	var storage [3][4096]byte
	var offsets [4096]uint16
	var form, cookie ragel.PercentColumn
	if form.Start(formContainerPlan, storage[1][:]) != nil || cookie.Start(cookieTransportReference, storage[2][:]) != nil {
		panic("invalid policy binding")
	}
	rr := objectTextReference.StartPercent(fieldplan.WordPlan(&w.words), containerPlan, storage[0][:], offsets[:])
	reject, status := rr.FeedColumns(raw, true, vecplan.IdentifierLeads(), func(f ragel.WordFacts) bool { return f.Hits == 0 }, &form, &cookie)
	base := rr.Projection()
	fp, cp := form.Projection(), cookie.Projection()
	for j, p := range []*ragel.PercentPlan{containerPlan, printableObjectReference, printableCookieReference, uriTextPlan, formTextPlan} {
		src := &base
		if j == 2 {
			src = &cp
		}
		if j == 4 {
			src = &fp
		}
		data, mask, ok, known := src.Read(p)
		w.layers[i][j] = testLayerFacts{bytes.Clone(data), mask, ok, known}
	}
	marker := rr.Classes&(vecplan.TextPrototype|vecplan.TextRecordKey) != 0
	return (status == 0 && w.layers[i][1].allowed && !marker), rr.Forms != 0, reject
}
func runCookieAdmission(w *objectCase, g *ragel.ListProgram, src []byte, _ string) uint64 {
	return w.checkMembers(g, src, false)
}
func (w *objectCase) checkMembers(g *ragel.ListProgram, src []byte, quota bool) uint64 {
	w.budget = httpRegionBudget{screen: true}
	w.totals = httpFieldTotals{}
	clear(w.views.groups)
	w.views.fields = w.views.fields[:0]
	b := &w.frame.batch
	b.slots = b.slots[:0]
	b.stats = HTTPScanStats{}
	b.init()
	if quota {
		b.cookieProjections = uint8(len(w.views.cookieMask))
	}
	var names ragel.ListNames
	cur := g.Read(src)
	rows := testCookieRows{batch: b}
	rows.collect(src, &names, &cur)
	rows.appendNames()
	w.operands = rows.operands
	var admitted uint64
	index := 0
	if err := w.session.ResetHTTP(plans.FlowCookie, 0, func(r FieldResult) {
		if r.Identity.Part != plans.FlowCookieValue {
			return
		}
		i := index
		index++
		m := &w.views.fields[i]
		if g != cookieplan.ScreenFields() {
			// Independent name binding for the unsubscribed reference grammar.
			m.binding(b.slots[i].name)
		}
		if !r.HasItem {
			panic("missing physical list item")
		}
		if m.wireForm == 0 {
			spelling := cookieplan.ReadSpelling(rows.operands[i])
			m.wireForm = uint16(spelling.Forms) | formChecked
			m.cookieHead = cookieLeadFacts(spelling.Forms >> 16)
		}
		v, full := r.Vector()
		d := recordLayout(&r.Facts, full)
		d.choose(LocCookie, m, &v, full)
		if d.raw.width >= 7 && d.raw.width <= 2048 && maskHas(&d.raw.mask, '%') {
			m.pendingLayer = uint8(i + 1)
			record, gap, word := w.referenceViews(i, rows.operands[i])
			if m.cookieObject&128 != 0 {
				record = record && m.cookieObject&1 == 0
				gap = m.cookieObject&2 != 0
			}
			if d.object(record, gap, word) {
				d.stage = fielddecision.FieldSettled
				d.shape = DimStructuredLike + 1
				d.fit = .8
			}
		}
		if d.stage == fielddecision.FieldSettled {
			d.apply(m)
			admitted |= 1 << i
		}
	}); err != nil {
		panic(err)
	}
	if n, e := w.session.Feed(src, true); n != len(src) || e != nil || index != len(b.slots) {
		panic("missing value subscription")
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
			raw := b.operands[j]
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
				for plan := range a.layers[left.pendingLayer-1] {
					x, y := a.layers[left.pendingLayer-1][plan], b.layers[right.pendingLayer-1][plan]
					l, lm, lo, lk := x.data, x.mask, x.allowed, x.known
					r, rm, ro, rk := y.data, y.mask, y.allowed, y.known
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
	alphabet := fieldplan.Alphabet()
	w.words[int(alphabet['s'])*fieldplan.IdentifierStride+int(alphabet['e'])] = 1 << alphabet['a']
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
		read := func(w *objectCase, quota bool) uint64 {
			return w.checkMembers(cookieplan.ScreenFields(), []byte(src), quota)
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
