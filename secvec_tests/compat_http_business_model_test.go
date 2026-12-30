//go:build minirehs_regions

package secvec_tests

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"reflect"
	"slices"
	"testing"

	"github.com/yaklang/secvec"
)

func businessExample(t testing.TB, raw []byte) secvec.HTTPBusinessObservation {
	t.Helper()
	d, cfg := businessWorker(t)
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	_, x, err := d.DetectBusinessInto(raw, cfg, nil, &w)
	if err != nil || !x.Complete() {
		t.Fatalf("observation: complete=%v err=%v", x.Complete(), err)
	}
	return x
}

func TestBusinessCompound(t *testing.T) {
	f := func(body string) secvec.HTTPBusinessObservation { return businessExample(t, businessRequest(body)) }
	events := f(`{"event":"open","time":1}`)
	joined := f(`{"time":1,"event":"open","metric":"units","value":7}`)
	metric := f(`{"metric":"units","value":7}`)
	separate := f(`[{"event":"open","time":1},{"metric":"units","value":7}]`)
	if joined.Signals() != separate.Signals() || !joined.Cooccurs(secvec.HTTPBusinessEvent, secvec.HTTPBusinessMetric) || separate.Cooccurs(secvec.HTTPBusinessEvent, secvec.HTTPBusinessMetric) {
		t.Fatal("co-occurrence across array elements")
	}
	if !joined.Cooccurs(secvec.HTTPBusinessMetric, secvec.HTTPBusinessEvent) {
		t.Error("lost reversed edge")
	}
	for _, bad := range []secvec.HTTPBusinessSignals{0, secvec.HTTPBusinessEvent, secvec.HTTPBusinessEvent | secvec.HTTPBusinessMetric, secvec.HTTPBusinessDocument} {
		if joined.Cooccurs(bad, secvec.HTTPBusinessEvent) || joined.Cooccurs(secvec.HTTPBusinessEvent, bad) {
			t.Errorf("invalid edge %x", bad)
		}
	}
	var ex []secvec.HTTPBusinessExample
	for i := 0; i < 3; i++ {
		g := fmt.Sprint(i)
		ex = append(ex, secvec.HTTPBusinessExample{"view", g, events}, secvec.HTTPBusinessExample{"meter", g, metric}, secvec.HTTPBusinessExample{"dashboard", g, joined})
	}
	m, err := secvec.FitHTTPBusiness(ex, secvec.HTTPBusinessOptions{})
	if err != nil || m.CenterCount() != 3 || modelJoinMask(t, m) == 0 {
		t.Fatal("missing joint modes", err)
	}
	for _, tc := range []struct {
		o     secvec.HTTPBusinessObservation
		label string
	}{
		{events, "view"}, {metric, "meter"}, {joined, "dashboard"}, {separate, ""},
		{f(`{"event":"open","time":1,"value":3}`), ""},
		{f(`{"event":"open","time":1,"page":3}`), "view"},
		{f(`[{"event":"open","time":1},{"value":3}]`), "view"},
	} {
		if got := m.Classify(&tc.o); got.Label != tc.label {
			t.Errorf("signals %#x want %q got %+v", tc.o.Signals(), tc.label, got)
		}
	}
	checkBusinessStorage(t, m)
}

func checkBusinessStorage(t *testing.T, m *secvec.HTTPBusinessModel) {
	t.Helper()
	p, err := m.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	copyModel, err := secvec.ParseHTTPBusinessModel(p)
	if err != nil || !reflect.DeepEqual(m, copyModel) {
		t.Fatalf("model roundtrip failed %v", err)
	}
	checkStoredCenters(t, p, m, copyModel)
	for _, i := range []int{-1, 0, m.CenterCount() + 1} {
		if c, ok := copyModel.Center(i); ok || c != (secvec.HTTPBusinessCenter{}) {
			t.Fatalf("accepted invalid center %d", i)
		}
	}
	q, err := copyModel.MarshalBinary()
	if err != nil || !bytes.Equal(p, q) {
		t.Fatal("noncanonical", err)
	}
	clear(p)
	if !reflect.DeepEqual(m, copyModel) {
		t.Fatal("retained serialized input")
	}
}

// Freeze the binary contract independently of the implementation's
// constants. Versions 3..8 have seven little-endian words after the magic.
const (
	businessMagic  = "SVBC\x05"
	businessHeader = len(businessMagic) + 7*4
)

func modelJoinMask(t *testing.T, m *secvec.HTTPBusinessModel) uint32 {
	t.Helper()
	p, err := m.MarshalBinary()
	if err != nil || len(p) < businessHeader {
		t.Fatalf("invalid business header: %v", err)
	}
	return binary.LittleEndian.Uint32(p[businessHeader-8:])
}

// Compare the public lookup on the parsed model to the original model's
// serialized metadata. Reading the public lookup on both sides alone
// would allow the same lookup error to pass twice.
func checkStoredCenters(t *testing.T, p []byte, m, copyModel *secvec.HTTPBusinessModel) {
	t.Helper()
	if len(p) < businessHeader+sha256.Size || string(p[:4]) != "SVBC" || p[4] < 3 || p[4] > 8 {
		t.Fatal("unknown center layout")
	}
	dims := int(binary.LittleEndian.Uint32(p[5:]))
	count := int(binary.LittleEndian.Uint32(p[businessHeader-4:]))
	if count != m.CenterCount() || count != copyModel.CenterCount() {
		t.Fatal("center count")
	}
	cursor := businessHeader
	if p[4]%2 == 0 {
		cursor += sha256.Size
	}
	// Three paired-value masks. The content format also stores nine ordered masks.
	tail := 2*3 + 4*dims
	if p[4] >= 7 {
		tail += 2 * 9
	}
	end := len(p) - sha256.Size
	for i := 1; i <= count; i++ {
		if cursor >= end {
			t.Fatalf("missing center %d", i)
		}
		n := int(p[cursor])
		cursor++
		if n == 0 || n+8 > end-cursor {
			t.Fatalf("missing metadata %d", i)
		}
		label := string(p[cursor : cursor+n])
		cursor += n
		want := secvec.HTTPBusinessCenter{
			Label: label, Support: int(binary.LittleEndian.Uint32(p[cursor:])),
			Cohesion: math.Float32frombits(binary.LittleEndian.Uint32(p[cursor+4:])),
		}
		if got, ok := copyModel.Center(i); !ok || got != want {
			t.Fatalf("center %d metadata mismatch", i)
		}
		if got, ok := m.Center(i); !ok || got != want {
			t.Fatalf("original center %d metadata mismatch", i)
		}
		cursor += 8 + tail
	}
	if cursor != end {
		t.Fatal("unaccounted center bytes")
	}
}

func TestBusinessStorage(t *testing.T) {
	a := businessExample(t, businessQuery("q=sensitive-example&page=9"))
	ex := []secvec.HTTPBusinessExample{{"搜索", "source-a", a}, {"搜索", "source-b", a}, {"搜索", "source-c", a}}
	m, err := secvec.FitHTTPBusiness(ex, secvec.HTTPBusinessOptions{MinSimilarity: 1, MinMargin: 1})
	if err != nil || m.Classify(&a).Label != "搜索" {
		t.Fatal("exact match", err)
	}
	checkBusinessStorage(t, m)
	p, err := m.MarshalBinary()
	if err != nil || bytes.Contains(p, []byte("sensitive-example")) || bytes.Contains(p, []byte("source-")) {
		t.Fatal("retained input", err)
	}
	reject := func(data []byte) {
		t.Helper()
		if _, err := secvec.ParseHTTPBusinessModel(data); err == nil {
			t.Fatalf("accepted invalid model of length %d", len(data))
		}
	}
	for n := 0; n < len(p); n++ {
		reject(p[:n])
	}
	resign := func(buf []byte) []byte {
		sum := sha256.Sum256(buf)
		return append(buf, sum[:]...)
	}
	end := len(p) - sha256.Size
	for _, pos := range []int{0, len(businessMagic), businessHeader - 4, businessHeader, businessHeader + 1} {
		b := bytes.Clone(p)
		b[pos] = 255
		reject(b)
		reject(resign(b[:end]))
	}
	for _, x := range []float32{-1, 2, float32(math.Inf(1)), float32(math.NaN())} {
		buf := bytes.Clone(p[:end])
		binary.LittleEndian.PutUint32(buf[end-4:], math.Float32bits(x))
		reject(resign(buf))
	}
	reject(resign(append(bytes.Clone(p[:end]), 0)))
	if _, err := (*secvec.HTTPBusinessModel)(nil).MarshalBinary(); err == nil {
		t.Fatal("empty model")
	}
	empty := businessExample(t, []byte("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"))
	if m.Classify(&empty).Status != secvec.HTTPBusinessUnknown {
		t.Fatal("no business data")
	}
	if _, err := secvec.FitHTTPBusiness([]secvec.HTTPBusinessExample{{"empty", "g", empty}}, secvec.HTTPBusinessOptions{}); err == nil {
		t.Fatal("fitted transport metadata alone")
	}
}

// Repair the checksum after mutations to exercise the format checks.
func FuzzBusinessModel(f *testing.F) {
	o := businessExample(f, businessRequest(`{"metric":"load","value":7}`))
	m, err := secvec.FitHTTPBusiness([]secvec.HTTPBusinessExample{{"load", "a", o}, {"load", "b", o}, {"load", "c", o}}, secvec.HTTPBusinessOptions{})
	if err != nil {
		f.Fatal(err)
	}
	for _, old := range []bool{false, true} {
		seed := *m

		bound, err := seed.BindVocabulary(nil)
		if err != nil {
			f.Fatal(err)
		}
		for _, model := range []*secvec.HTTPBusinessModel{&seed, bound} {
			data, err := model.MarshalBinary()
			if err != nil {
				f.Fatal(err)
			}
			// The v3/v4 and v5/v6 records share their encoding. Produce
			// both historical seeds without mutating private model state.
			if old {
				if data[4] != 5 && data[4] != 6 {
					f.Fatal("unexpected model version")
				}
				data[4] -= 2
				sum := sha256.Sum256(data[:len(data)-sha256.Size])
				copy(data[len(data)-sha256.Size:], sum[:])
				previous, err := secvec.ParseHTTPBusinessModel(data)
				if err != nil {
					f.Fatal(err)
				}
				again, err := previous.MarshalBinary()
				if err != nil || !bytes.Equal(again, data) {
					f.Fatal("legacy seed changed", err)
				}
			}
			f.Add(data[:len(data)-sha256.Size])
		}
	}
	f.Fuzz(func(t *testing.T, content []byte) {
		if len(content) > 64<<10 {
			return
		}
		hash := sha256.Sum256(content)
		data := append(bytes.Clone(content), hash[:]...)
		parsed, err := secvec.ParseHTTPBusinessModel(data)
		if err != nil {
			return
		}
		again, err := parsed.MarshalBinary()
		if err != nil || !bytes.Equal(again, data) {
			t.Fatal("accepted a noncanonical model", err)
		}
	})
}

func TestBusinessVocabularyBinding(t *testing.T) {
	d, cfg := businessWorker(t)
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	raw := businessRequest(`{"articleRef":"journal","copies":2}`)
	observe := func(p *secvec.HTTPProfile) secvec.HTTPBusinessObservation {
		t.Helper()
		_, o, err := d.DetectBusinessInto(raw, cfg, p, &w)
		if err != nil || !o.Complete() {
			t.Fatal("observe", err)
		}
		return o
	}
	aliases := []secvec.HTTPBusinessAlias{{secvec.LocBody, "articleRef", "sku"}, {secvec.LocBody, "copies", "quantity"}}
	profile, err := (*secvec.HTTPProfile)(nil).WithBusinessAliases(aliases...)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(aliases)
	same, err := profile.WithBusinessAliases(aliases...)
	if err != nil || aliases[0].Name != "copies" {
		t.Fatal("changed alias order", err)
	}
	input := observe(profile)
	ex := []secvec.HTTPBusinessExample{{"orders", "a", input}, {"orders", "b", input}, {"orders", "c", input}}
	source, err := secvec.FitHTTPBusiness(ex, secvec.HTTPBusinessOptions{})
	if err != nil {
		t.Fatal(err)
	}
	portable, _ := source.MarshalBinary()
	model, err := source.BindVocabulary(profile)
	if err != nil || !model.AcceptsVocabulary(same) || model.AcceptsVocabulary(nil) {
		t.Fatal("bad vocabulary", err)
	}
	checkBusinessStorage(t, model)
	data, err := model.MarshalBinary()
	if err != nil || bytes.Contains(data, []byte("articleRef")) {
		t.Fatal("stored source key", err)
	}
	// Even a valid checksum cannot make a truncated fingerprint valid.
	short := bytes.Clone(data[:businessHeader+sha256.Size-1])
	sum := sha256.Sum256(short)
	if _, err = secvec.ParseHTTPBusinessModel(append(short, sum[:]...)); err == nil {
		t.Fatal("truncated vocabulary")
	}
	model, err = secvec.ParseHTTPBusinessModel(data)
	if err != nil {
		t.Fatal(err)
	}
	clear(data)
	for _, alias := range []secvec.HTTPBusinessAlias{
		{secvec.LocBody, "copies", "value"}, {secvec.LocQuery, "copies", "quantity"}, {secvec.LocBody, "Copies", "quantity"}, {},
	} {
		var other []secvec.HTTPBusinessAlias
		if alias.Name != "" {
			other = []secvec.HTTPBusinessAlias{alias, aliases[1]}
		}
		p, err := profile.WithBusinessAliases(other...)
		if err != nil || model.AcceptsVocabulary(p) || !source.AcceptsVocabulary(p) {
			t.Fatal("unexpected vocabulary compatibility", err)
		}
		if _, err := model.BindVocabulary(p); err == nil {
			t.Fatal("rebound a deployed model")
		}
		o := observe(p)
		if r := model.Classify(&o); r.Status != secvec.HTTPBusinessVocabularyMismatch || r.Label != "" || r.Center != 0 {
			t.Fatalf("wrong service %+v", r)
		}
		o = observe(same)
		if r := model.Classify(&o); r.Label != "orders" {
			t.Fatalf("workspace reuse %+v", r)
		}
	}
	builtin, err := source.BindVocabulary(nil)
	if err != nil || builtin.AcceptsVocabulary(profile) || !builtin.AcceptsVocabulary(nil) {
		t.Fatal("built-in vocabulary", err)
	}
	checkBusinessStorage(t, builtin)
	if r := model.Classify(&secvec.HTTPBusinessObservation{}); r.Status != secvec.HTTPBusinessIncomplete {
		t.Fatal("masked missing input", r)
	}
	if again, _ := source.MarshalBinary(); !bytes.Equal(again, portable) {
		t.Fatal("modified portable model")
	}
	if n := testing.AllocsPerRun(100, func() { model.Classify(&input) }); n != 0 {
		t.Fatalf("bound classify allocs=%g", n)
	}
}

func TestBusinessIncidentalDocument(t *testing.T) {
	f := func(body string) secvec.HTTPBusinessObservation { return businessExample(t, businessRequest(body)) }
	ex := []secvec.HTTPBusinessExample{
		{"metrics", "a", f(`{"metric":"visits","value":7}`)},
		{"metrics", "b", f(`{"measurement":"cpu","reading":42}`)},
		{"metrics", "c", f(`{"series":"load","value":5}`)},
	}
	m, err := secvec.FitHTTPBusiness(ex, secvec.HTTPBusinessOptions{})
	if err != nil {
		t.Fatal(err)
	}
	o := f(`{"metric":"requests","value":12,"preferences":"{\"unit\":\"km\",\"color\":\"green\"}"}`)
	if o.Signals() != secvec.HTTPBusinessMetric|secvec.HTTPBusinessDocument {
		t.Fatalf("missing document or pair %#x", o.Signals())
	}
	original := o
	if got := m.Classify(&o); got.Label != "metrics" || got.Center == 0 {
		t.Fatalf("incidental setting obscured measurement %+v", got)
	}
	// A weak shape cannot make up for missing roles or an unsupported type.
	for _, body := range []string{
		`{"preferences":"{\"color\":\"green\"}"}`,
		`{"metric":"visits","preferences":"{\"color\":\"green\"}"}`,
		`{"metric":"visits","value":true,"preferences":"{\"color\":\"green\"}"}`,
		`[{"metric":"visits"},{"value":12,"preferences":"{\"color\":\"green\"}"}]`,
	} {
		b := f(body)
		if got := m.Classify(&b); got.Center != 0 || got.Label != "" {
			t.Fatalf("unsupported binding %+v", got)
		}
	}
	if n := testing.AllocsPerRun(50, func() { m.Classify(&o) }); n != 0 {
		t.Fatalf("document classification allocated %.1f", n)
	}
	// The fit and query paths must normalize the same way. Input summaries
	// are immutable and may also be used with an earlier model.
	for i := range ex {
		ex[i].Observation = o
	}
	trained, err := secvec.FitHTTPBusiness(ex, secvec.HTTPBusinessOptions{MinSimilarity: 1})
	if err != nil || trained.Classify(&o).Label != "metrics" || ex[1].Observation != original || o != original {
		t.Fatal("document example changed during fitting or classification", err)
	}
	checkBusinessStorage(t, trained)
}

func TestBusinessLegacyProjection(t *testing.T) {
	o := businessExample(t, businessRequest(`{"sku":"item","qty":2,"document":"{\"lang\":\"es\",\"theme\":1}"}`))
	if o.Signals() != secvec.HTTPBusinessOrder|secvec.HTTPBusinessDocument || 1<<(bizDocument-bizRelation) != secvec.HTTPBusinessDocument {
		t.Fatalf("unexpected document roles %#x", o.Signals())
	}
	old := businessProjection(t, &o, secvec.BusinessDocumentV3View)
	current := businessProjection(t, &o, secvec.BusinessRelationView)
	const order = bizRelation + 6
	if old[order] != old[bizDocument] || old[order] == 0 || current[order] != 4*current[bizDocument] {
		t.Fatal("role and document weights")
	}
	legacy := businessFixture(t, legacyBusinessMagic, secvec.HTTPBusinessOptions{MaxCenters: 1, MinGroups: 3, MinSimilarity: 1, MinMargin: .1}, []businessCenterFixture{{label: "orders", groups: 3, cohesion: 1, vector: old, values: businessDimensions(&o)}})
	for _, magic := range []string{legacyBusinessMagic, legacyBoundMagic} {
		if magic == legacyBoundMagic {
			var err error
			legacy, err = legacy.BindVocabulary(nil)
			if err != nil {
				t.Fatal(err)
			}
		}
		data, err := legacy.MarshalBinary()
		if err != nil || !bytes.HasPrefix(data, []byte(magic)) {
			t.Fatal("legacy model format", err)
		}
		m, err := secvec.ParseHTTPBusinessModel(data)
		if err != nil || m.Classify(&o).Label != "orders" {
			t.Fatal("legacy document weighting lost", err)
		}
		again, err := m.MarshalBinary()
		if err != nil || !bytes.Equal(again, data) {
			t.Fatal("legacy model rewritten", err)
		}
	}
}

func TestBusinessGroupBalance(t *testing.T) {
	search := businessExample(t, businessQuery("q=tea&page=2"))
	find := businessExample(t, businessQuery("search=tools&offset=11"))
	query := businessExample(t, businessRequest(`{"operationName":"Browse","query":"query Browse {books { title }}"}`))
	metrics := businessExample(t, businessRequest(`{"metric":"units","value":33}`))
	other := businessExample(t, businessRequest(`{"item_id":"books","quantity":9}`))
	var ex []secvec.HTTPBusinessExample
	for i := 0; i < 4; i++ {
		k := fmt.Sprint(i)
		ex = append(ex, secvec.HTTPBusinessExample{"catalog", "browse-" + k, query}, secvec.HTTPBusinessExample{"catalog", "search-" + k, search}, secvec.HTTPBusinessExample{"telemetry", k, metrics})
	}
	ex = append(ex, secvec.HTTPBusinessExample{"catalog", "search-0", find})
	fit := func() *secvec.HTTPBusinessModel {
		t.Helper()
		m, err := secvec.FitHTTPBusiness(ex, secvec.HTTPBusinessOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := fit()
	if m.CenterCount() != 3 {
		t.Fatalf("expected two catalog modes and one telemetry mode, got %d", m.CenterCount())
	}
	for i := 0; i < 300; i++ {
		ex = append(ex, ex[len(ex)-1])
	}
	slices.Reverse(ex)
	if !reflect.DeepEqual(m, fit()) {
		t.Fatal("input order or repeated derivatives changed centers")
	}
	clear(ex)
	for _, tc := range []struct {
		input secvec.HTTPBusinessObservation
		want  string
	}{
		{find, "catalog"}, {search, "catalog"}, {query, "catalog"}, {metrics, "telemetry"},
	} {
		r := m.Classify(&tc.input)
		if r.Status != secvec.HTTPBusinessMatched || r.Label != tc.want || r.Support != 4 || r.Margin <= 0 || r.Cohesion < .85 || r.Similarity < .85 {
			t.Errorf("want %q got %+v", tc.want, r)
		}
	}
	if r := m.Classify(&other); r.Status != secvec.HTTPBusinessDistant || r.Label != "" {
		t.Errorf("unseen business %+v", r)
	}
	if n := testing.AllocsPerRun(100, func() { m.Classify(&metrics) }); n != 0 {
		t.Fatalf("classify allocs=%v", n)
	}
}

func TestBusinessAbstention(t *testing.T) {
	a := businessExample(t, businessQuery("q=tea&limit=1"))
	b := businessExample(t, businessRequest(`{"metric":"units","value":73}`))
	var examples []secvec.HTTPBusinessExample
	check := func(want secvec.HTTPBusinessStatus) {
		t.Helper()
		m, err := secvec.FitHTTPBusiness(examples, secvec.HTTPBusinessOptions{})
		if err != nil {
			t.Fatal(err)
		}
		r := m.Classify(&a)
		if r.Status != want || r.Label != "" {
			t.Errorf("want %d got %+v", want, r)
		}
		if r = m.Classify(&secvec.HTTPBusinessObservation{}); r.Status != secvec.HTTPBusinessIncomplete || r.Label != "" {
			t.Errorf("partial %+v", r)
		}
	}
	for i := 0; i < 8; i++ {
		examples = append(examples, secvec.HTTPBusinessExample{"books", "single", a}, secvec.HTTPBusinessExample{"metrics", fmt.Sprint(i), b})
	}
	check(secvec.HTTPBusinessSparse)
	for i := 0; i < 4; i++ {
		examples = append(examples, secvec.HTTPBusinessExample{"books", fmt.Sprint(i), a}, secvec.HTTPBusinessExample{"browsing", fmt.Sprint(i), a})
	}
	check(secvec.HTTPBusinessAmbiguous)
	for _, opt := range []secvec.HTTPBusinessOptions{{MaxCenters: -1}, {MaxCenters: 9}, {MinGroups: 1}, {MinMargin: -.5}, {MinSimilarity: 2}, {MinSimilarity: float32(math.NaN())}, {MinMargin: float32(math.Inf(1))}} {
		if _, err := secvec.FitHTTPBusiness(examples, opt); err == nil {
			t.Errorf("accepted %+v", opt)
		}
	}
	for _, ex := range [][]secvec.HTTPBusinessExample{nil, {{"a", "", a}}, {{"", "g", a}}, {{"a\nb", "g", a}}, {{"a", "g", secvec.HTTPBusinessObservation{}}}} {
		if _, err := secvec.FitHTTPBusiness(ex, secvec.HTTPBusinessOptions{}); err == nil {
			t.Error("bad training example accepted")
		}
	}
}

func TestBusinessValueSupport(t *testing.T) {
	f := func(s string) secvec.HTTPBusinessObservation { return businessExample(t, businessRequest(s)) }
	reading := f(`{"metric":"load","value":5}`)
	switchOn := f(`{"metric":"online","value":true}`)
	text := f(`{"metric":"state","value":"true"}`)
	// Extra unpaired keys in separate records must not teach the model
	// anything about the type of a paired reading.
	other := f(`[{"metric":"height","value":3},{"value":true}]`)
	if other.PairedDomains() != reading.PairedDomains() || switchOn.PairedDomains() == reading.PairedDomains() || text.PairedDomains() == switchOn.PairedDomains() {
		t.Fatalf("value domains %v %v %v %v", reading.PairedDomains(), switchOn.PairedDomains(), text.PairedDomains(), other.PairedDomains())
	}
	var ex []secvec.HTTPBusinessExample
	for _, g := range []string{"a", "b", "c"} {
		ex = append(ex, secvec.HTTPBusinessExample{"meter", g, reading})
	}
	fit := func() *secvec.HTTPBusinessModel {
		t.Helper()
		m, err := secvec.FitHTTPBusiness(ex, secvec.HTTPBusinessOptions{MaxCenters: 1})
		if err != nil {
			t.Fatal(err)
		}
		checkBusinessStorage(t, m)
		return m
	}
	m := fit()
	for _, v := range []string{"0", "-12.5", "1.5e2", `"378"`} {
		o := f(`{"measurement":"distance","reading":` + v + `}`)
		if r := m.Classify(&o); r.Label != "meter" || r.Mismatch != 0 {
			t.Errorf("reading %s got %+v", v, r)
		}
	}
	for i := 0; i < 100; i++ {
		ex = append(ex, secvec.HTTPBusinessExample{"meter", "d", switchOn})
	}
	if r := fit().Classify(&switchOn); r.Status != secvec.HTTPBusinessAmbiguous || r.Mismatch != secvec.HTTPBusinessMetric || r.Label != "" {
		t.Fatal("single source", r)
	}
	ex = append(ex, secvec.HTTPBusinessExample{"meter", "e", switchOn}, secvec.HTTPBusinessExample{"meter", "f", switchOn})
	m = fit()
	for _, o := range []secvec.HTTPBusinessObservation{reading, switchOn} {
		if r := m.Classify(&o); r.Label != "meter" || r.Support != 6 || r.Mismatch != 0 {
			t.Fatalf("supported %v got %+v", o.PairedDomains(), r)
		}
	}
	if r := m.Classify(&text); r.Label != "" || r.Mismatch != secvec.HTTPBusinessMetric {
		t.Fatal("boolean and text confused", r)
	}
}

func TestBusinessSupportPerPairedKind(t *testing.T) {
	// Four independent templates suffice for the center but neither
	// scalar kind has the required three independent templates.
	text := businessExample(t, businessRequest(`{"metric":"phase","value":"ready"}`))
	flag := businessExample(t, businessRequest(`{"metric":"active","value":true}`))
	ex := []secvec.HTTPBusinessExample{
		{"meter", "a", text}, {"meter", "b", text},
		{"meter", "c", flag}, {"meter", "d", flag},
		{"meter", "a", text}, {"meter", "c", flag},
	}
	fit := func() *secvec.HTTPBusinessModel {
		t.Helper()
		m, err := secvec.FitHTTPBusiness(ex, secvec.HTTPBusinessOptions{MaxCenters: 1})
		if err != nil {
			t.Fatal(err)
		}
		checkBusinessStorage(t, m)
		return m
	}
	m := fit()
	for _, o := range []secvec.HTTPBusinessObservation{text, flag} {
		r := m.Classify(&o)
		if r.Status != secvec.HTTPBusinessAmbiguous || r.Label != "" || r.Support != 4 || r.Mismatch != secvec.HTTPBusinessMetric {
			t.Fatalf("insufficient per-kind support %+v", r)
		}
	}
	ex = append(ex, secvec.HTTPBusinessExample{"meter", "e", text})
	m = fit()
	if r := m.Classify(&text); r.Label != "meter" || r.Mismatch != 0 {
		t.Fatalf("supported reading %+v", r)
	}
	if r := m.Classify(&flag); r.Label != "" || r.Mismatch != secvec.HTTPBusinessMetric {
		t.Fatalf("unsupported reading %+v", r)
	}
}

func TestBusinessTypedCenters(t *testing.T) {
	field := func(content string) secvec.HTTPBusinessObservation {
		return businessExample(t, businessRequest(content))
	}
	var ex []secvec.HTTPBusinessExample
	for _, g := range []string{"north", "south", "west"} {
		ex = append(ex,
			secvec.HTTPBusinessExample{"distance", g, field(`{"metric":"distance","value":42}`)},
			secvec.HTTPBusinessExample{"switch", g, field(`{"metric":"online","value":true}`)},
			secvec.HTTPBusinessExample{"state", g, field(`{"metric":"stage","value":"green"}`)},
		)
	}
	m, err := secvec.FitHTTPBusiness(ex, secvec.HTTPBusinessOptions{})
	if err != nil {
		t.Fatal(err)
	}
	checkBusinessStorage(t, m)
	for _, c := range []struct{ body, want string }{
		{`{"series":"sensor","reading":-2.5}`, "distance"},
		{`{"series":"sensor","reading":false}`, "switch"},
		{`{"series":"sensor","reading":"false"}`, "state"},
		{`[{"series":"sensor","reading":14},{"reading":true}]`, "distance"},
		{`[{"metric":"sensor","value":3},{"metric":"sensor","value":true}]`, ""},
		{`[{"metric":"sensor"},{"value":3}]`, ""},
	} {
		o := field(c.body)
		if got := m.Classify(&o); got.Label != c.want {
			t.Fatalf("want %q got %+v", c.want, got)
		}
	}
}

// Independently find the winner and its strongest different-label
// competitor using dense products. Include the sparse/dense crossover,
// same-label ties, exact ties across labels and the last coordinate.
func TestBusinessProduct(t *testing.T) {
	var query secvec.HTTPBusinessVector
	opts := secvec.HTTPBusinessOptions{MaxCenters: 2, MinSimilarity: .1, MinGroups: 2, MinMargin: .02}
	var centers []businessCenterFixture
	for i := 0; i < 16; i++ {
		c := businessCenterFixture{label: fmt.Sprint(i / 2), groups: i + 2, cohesion: 1}
		for j := range c.vector {
			c.vector[j] = float32((j*(i+7) + i) % 17)
		}
		unitBusinessFixture(&c.vector)
		centers = append(centers, c)
	}
	// Check all remainders, including a winning center at the tail.

	for count := 1; count <= len(centers); count++ {
		centers := centers[:count]
		m := businessFixture(t, businessMagic, opts, centers)
		for _, n := range []int{1, 9, bizSize / 2, bizSize/2 + 1, bizSize} {
			clear(query[:])
			for i := 0; i < n; i++ {
				query[bizSize-1-i] = float32(i%7 + 1)
			}
			unitBusinessFixture(&query)
			best, second, at := float32(-1), float32(0), 0
			for i := range centers {
				if s := clampedBusinessDot(secvec.DotSlice(query[:], centers[i].vector[:])); s > best {
					best, at = s, i
				}
			}
			for i := range centers {
				if centers[i].label != centers[at].label {
					second = max(second, clampedBusinessDot(secvec.DotSlice(query[:], centers[i].vector[:])))
				}
			}
			got, ok := m.Distance(&query)
			if !ok {
				t.Fatal("vector rejected")
			}
			if got.Similarity != best || got.Margin != best-second || got.Support != at+2 {
				t.Fatalf("centers=%d n=%d got %+v want similarity=%g margin=%g index=%d", count, n, got, best, best-second, at)
			}
		}
	}
	o := businessExample(t, businessQuery("q=tea&offset=7"))
	centers[0].vector, centers[1].vector = businessProjection(t, &o, secvec.BusinessFieldView), businessProjection(t, &o, secvec.BusinessFieldView)
	centers[0].values, centers[1].values = businessDimensions(&o), businessDimensions(&o)
	m := businessFixture(t, businessMagic, opts, centers)
	if r := m.Classify(&o); r.Status != secvec.HTTPBusinessMatched || r.Center != 1 {
		t.Fatal(r)
	}
	centers[4].vector = businessProjection(t, &o, secvec.BusinessFieldView)
	centers[4].values = businessDimensions(&o)
	m = businessFixture(t, businessMagic, opts, centers)
	if r := m.Classify(&o); r.Status != secvec.HTTPBusinessAmbiguous || r.Margin != 0 || r.Label != "" || r.Center != 0 {
		t.Fatal(r)
	}
	if a := testing.AllocsPerRun(100, func() { m.Classify(&o) }); a != 0 {
		t.Fatalf("sparse allocs=%g", a)
	}
}

func TestBusinessConcurrentModel(t *testing.T) {
	o := businessExample(t, businessQuery("q=tea&limit=1"))
	m, err := secvec.FitHTTPBusiness([]secvec.HTTPBusinessExample{{"catalog", "a", o}, {"catalog", "b", o}, {"catalog", "c", o}}, secvec.HTTPBusinessOptions{})
	if err != nil {
		t.Fatal(err)
	}
	d, cfg := businessWorker(t)
	for i := 0; i < 4; i++ {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			var w secvec.HTTPRegionWorkspace
			for j := 0; j < 15; j++ {
				_, obs, err := d.DetectBusinessInto(businessQuery(fmt.Sprintf("q=tea&limit=%d", j)), cfg, nil, &w)
				if err != nil || m.Classify(&obs).Label != "catalog" {
					t.Fatal(j, err)
				}
			}
		})
	}
}
