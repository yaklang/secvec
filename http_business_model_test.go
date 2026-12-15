//go:build minirehs_regions

package secvec

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"reflect"
	"slices"
	"testing"
)

func businessExample(t testing.TB, raw []byte) HTTPBusinessObservation {
	t.Helper()
	d, cfg := businessWorker(t)
	var w HTTPRegionWorkspace
	defer w.Close()
	_, x, err := d.DetectBusinessInto(raw, cfg, nil, &w)
	if err != nil || !x.Complete() {
		t.Fatalf("observation: complete=%v err=%v", x.Complete(), err)
	}
	return x
}

func TestBusinessCompound(t *testing.T) {
	f := func(body string) HTTPBusinessObservation { return businessExample(t, businessRequest(body)) }
	events := f(`{"event":"open","time":1}`)
	joined := f(`{"time":1,"event":"open","metric":"units","value":7}`)
	metric := f(`{"metric":"units","value":7}`)
	separate := f(`[{"event":"open","time":1},{"metric":"units","value":7}]`)
	if joined.Signals() != separate.Signals() || joined.vector[bizJoined+businessEdge(4, 5)] == 0 || separate.vector[bizJoined+businessEdge(4, 5)] != 0 {
		t.Fatal("co-occurrence across array elements")
	}
	var ex []HTTPBusinessExample
	for i := 0; i < 3; i++ {
		g := fmt.Sprint(i)
		ex = append(ex, HTTPBusinessExample{"view", g, events}, HTTPBusinessExample{"meter", g, metric}, HTTPBusinessExample{"dashboard", g, joined})
	}
	m, err := FitHTTPBusiness(ex, HTTPBusinessOptions{})
	if err != nil || m.CenterCount() != 3 || m.joined == 0 {
		t.Fatal("missing joint modes", err)
	}
	for _, tc := range []struct {
		o     HTTPBusinessObservation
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

func checkBusinessStorage(t *testing.T, m *HTTPBusinessModel) {
	t.Helper()
	p, err := m.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	copyModel, err := ParseHTTPBusinessModel(p)
	if err != nil || !reflect.DeepEqual(m, copyModel) {
		t.Fatalf("model roundtrip failed %v", err)
	}
	for i, want := range m.centers {
		c, ok := copyModel.Center(i + 1)
		if !ok || c.Label != want.label || c.Support != want.groups || c.Cohesion != want.cohesion {
			t.Fatalf("center %d metadata mismatch", i+1)
		}
	}
	for _, i := range []int{-1, 0, m.CenterCount() + 1} {
		if c, ok := copyModel.Center(i); ok || c != (HTTPBusinessCenter{}) {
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

func TestBusinessStorage(t *testing.T) {
	a := businessExample(t, businessQuery("q=sensitive-example&page=9"))
	ex := []HTTPBusinessExample{{"搜索", "source-a", a}, {"搜索", "source-b", a}, {"搜索", "source-c", a}}
	m, err := FitHTTPBusiness(ex, HTTPBusinessOptions{MinSimilarity: 1, MinMargin: 1})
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
		if _, err := ParseHTTPBusinessModel(data); err == nil {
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
	if _, err := (*HTTPBusinessModel)(nil).MarshalBinary(); err == nil {
		t.Fatal("empty model")
	}
	empty := businessExample(t, []byte("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"))
	if m.Classify(&empty).Status != HTTPBusinessUnknown {
		t.Fatal("no business data")
	}
	if _, err := FitHTTPBusiness([]HTTPBusinessExample{{"empty", "g", empty}}, HTTPBusinessOptions{}); err == nil {
		t.Fatal("fitted transport metadata alone")
	}
}

// Repair the checksum after mutations to exercise the format checks.
func FuzzBusinessModel(f *testing.F) {
	o := businessExample(f, businessRequest(`{"metric":"load","value":7}`))
	m, err := FitHTTPBusiness([]HTTPBusinessExample{{"load", "a", o}, {"load", "b", o}, {"load", "c", o}}, HTTPBusinessOptions{})
	if err != nil {
		f.Fatal(err)
	}
	for _, old := range []bool{false, true} {
		seed := *m
		seed.legacy = old
		bound, err := seed.BindVocabulary(nil)
		if err != nil {
			f.Fatal(err)
		}
		for _, model := range []*HTTPBusinessModel{&seed, bound} {
			data, err := model.MarshalBinary()
			if err != nil {
				f.Fatal(err)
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
		parsed, err := ParseHTTPBusinessModel(data)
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
	var w HTTPRegionWorkspace
	defer w.Close()
	raw := businessRequest(`{"articleRef":"journal","copies":2}`)
	observe := func(p *HTTPProfile) HTTPBusinessObservation {
		t.Helper()
		_, o, err := d.DetectBusinessInto(raw, cfg, p, &w)
		if err != nil || !o.Complete() {
			t.Fatal("observe", err)
		}
		return o
	}
	aliases := []HTTPBusinessAlias{{LocBody, "articleRef", "sku"}, {LocBody, "copies", "quantity"}}
	profile, err := (*HTTPProfile)(nil).WithBusinessAliases(aliases...)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(aliases)
	same, err := profile.WithBusinessAliases(aliases...)
	if err != nil || aliases[0].Name != "copies" {
		t.Fatal("changed alias order", err)
	}
	input := observe(profile)
	ex := []HTTPBusinessExample{{"orders", "a", input}, {"orders", "b", input}, {"orders", "c", input}}
	source, err := FitHTTPBusiness(ex, HTTPBusinessOptions{})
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
	if _, err = ParseHTTPBusinessModel(append(short, sum[:]...)); err == nil {
		t.Fatal("truncated vocabulary")
	}
	model, err = ParseHTTPBusinessModel(data)
	if err != nil {
		t.Fatal(err)
	}
	clear(data)
	for _, alias := range []HTTPBusinessAlias{
		{LocBody, "copies", "value"}, {LocQuery, "copies", "quantity"}, {LocBody, "Copies", "quantity"}, {},
	} {
		var other []HTTPBusinessAlias
		if alias.Name != "" {
			other = []HTTPBusinessAlias{alias, aliases[1]}
		}
		p, err := profile.WithBusinessAliases(other...)
		if err != nil || model.AcceptsVocabulary(p) || !source.AcceptsVocabulary(p) {
			t.Fatal("unexpected vocabulary compatibility", err)
		}
		if _, err := model.BindVocabulary(p); err == nil {
			t.Fatal("rebound a deployed model")
		}
		o := observe(p)
		if r := model.Classify(&o); r.Status != HTTPBusinessVocabularyMismatch || r.Label != "" || r.Center != 0 {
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
	if r := model.Classify(&HTTPBusinessObservation{}); r.Status != HTTPBusinessIncomplete {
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
	f := func(body string) HTTPBusinessObservation { return businessExample(t, businessRequest(body)) }
	ex := []HTTPBusinessExample{
		{"metrics", "a", f(`{"metric":"visits","value":7}`)},
		{"metrics", "b", f(`{"measurement":"cpu","reading":42}`)},
		{"metrics", "c", f(`{"series":"load","value":5}`)},
	}
	m, err := FitHTTPBusiness(ex, HTTPBusinessOptions{})
	if err != nil {
		t.Fatal(err)
	}
	o := f(`{"metric":"requests","value":12,"preferences":"{\"unit\":\"km\",\"color\":\"green\"}"}`)
	if o.Signals() != HTTPBusinessMetric|HTTPBusinessDocument {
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
	trained, err := FitHTTPBusiness(ex, HTTPBusinessOptions{MinSimilarity: 1})
	if err != nil || trained.Classify(&o).Label != "metrics" || ex[1].Observation != original || o != original {
		t.Fatal("document example changed during fitting or classification", err)
	}
	checkBusinessStorage(t, trained)
}

func TestBusinessLegacyProjection(t *testing.T) {
	o := businessExample(t, businessRequest(`{"sku":"item","qty":2,"document":"{\"lang\":\"es\",\"theme\":1}"}`))
	if o.Signals() != HTTPBusinessOrder|HTTPBusinessDocument || 1<<(bizDocument-bizRelation) != HTTPBusinessDocument {
		t.Fatalf("unexpected document roles %#x", o.Signals())
	}
	var old, current businessVector
	o.project(&old, true)
	o.project(&current, false)
	const order = bizRelation + 6
	if old[order] != old[bizDocument] || old[order] == 0 || current[order] != 4*current[bizDocument] {
		t.Fatal("role and document weights")
	}
	legacy := &HTTPBusinessModel{
		legacy: true, options: HTTPBusinessOptions{MaxCenters: 1, MinGroups: 3, MinSimilarity: 1, MinMargin: .1},
		centers: []businessCenter{{label: "orders", groups: 3, cohesion: 1, vector: old, values: o.values}},
	}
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
		m, err := ParseHTTPBusinessModel(data)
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
	var ex []HTTPBusinessExample
	for i := 0; i < 4; i++ {
		k := fmt.Sprint(i)
		ex = append(ex, HTTPBusinessExample{"catalog", "browse-" + k, query}, HTTPBusinessExample{"catalog", "search-" + k, search}, HTTPBusinessExample{"telemetry", k, metrics})
	}
	ex = append(ex, HTTPBusinessExample{"catalog", "search-0", find})
	fit := func() *HTTPBusinessModel {
		t.Helper()
		m, err := FitHTTPBusiness(ex, HTTPBusinessOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := fit()
	if len(m.centers) != 3 {
		t.Fatalf("expected two catalog modes and one telemetry mode, got %d", len(m.centers))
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
		input HTTPBusinessObservation
		want  string
	}{
		{find, "catalog"}, {search, "catalog"}, {query, "catalog"}, {metrics, "telemetry"},
	} {
		r := m.Classify(&tc.input)
		if r.Status != HTTPBusinessMatched || r.Label != tc.want || r.Support != 4 || r.Margin <= 0 || r.Cohesion < .85 || r.Similarity < .85 {
			t.Errorf("want %q got %+v", tc.want, r)
		}
	}
	if r := m.Classify(&other); r.Status != HTTPBusinessDistant || r.Label != "" {
		t.Errorf("unseen business %+v", r)
	}
	if n := testing.AllocsPerRun(100, func() { m.Classify(&metrics) }); n != 0 {
		t.Fatalf("classify allocs=%v", n)
	}
}

func TestBusinessAbstention(t *testing.T) {
	a := businessExample(t, businessQuery("q=tea&limit=1"))
	b := businessExample(t, businessRequest(`{"metric":"units","value":73}`))
	var examples []HTTPBusinessExample
	check := func(want HTTPBusinessStatus) {
		t.Helper()
		m, err := FitHTTPBusiness(examples, HTTPBusinessOptions{})
		if err != nil {
			t.Fatal(err)
		}
		r := m.Classify(&a)
		if r.Status != want || r.Label != "" {
			t.Errorf("want %d got %+v", want, r)
		}
		if r = m.Classify(&HTTPBusinessObservation{}); r.Status != HTTPBusinessIncomplete || r.Label != "" {
			t.Errorf("partial %+v", r)
		}
	}
	for i := 0; i < 8; i++ {
		examples = append(examples, HTTPBusinessExample{"books", "single", a}, HTTPBusinessExample{"metrics", fmt.Sprint(i), b})
	}
	check(HTTPBusinessSparse)
	for i := 0; i < 4; i++ {
		examples = append(examples, HTTPBusinessExample{"books", fmt.Sprint(i), a}, HTTPBusinessExample{"browsing", fmt.Sprint(i), a})
	}
	check(HTTPBusinessAmbiguous)
	for _, opt := range []HTTPBusinessOptions{{MaxCenters: -1}, {MaxCenters: 9}, {MinGroups: 1}, {MinMargin: -.5}, {MinSimilarity: 2}, {MinSimilarity: float32(math.NaN())}, {MinMargin: float32(math.Inf(1))}} {
		if _, err := FitHTTPBusiness(examples, opt); err == nil {
			t.Errorf("accepted %+v", opt)
		}
	}
	for _, ex := range [][]HTTPBusinessExample{nil, {{"a", "", a}}, {{"", "g", a}}, {{"a\nb", "g", a}}, {{"a", "g", HTTPBusinessObservation{}}}} {
		if _, err := FitHTTPBusiness(ex, HTTPBusinessOptions{}); err == nil {
			t.Error("bad training example accepted")
		}
	}
}

func TestBusinessValueSupport(t *testing.T) {
	f := func(s string) HTTPBusinessObservation { return businessExample(t, businessRequest(s)) }
	reading := f(`{"metric":"load","value":5}`)
	switchOn := f(`{"metric":"online","value":true}`)
	text := f(`{"metric":"state","value":"true"}`)
	// Extra unpaired keys in separate records must not teach the model
	// anything about the type of a paired reading.
	other := f(`[{"metric":"height","value":3},{"value":true}]`)
	if other.values != reading.values || switchOn.values == reading.values || text.values == switchOn.values {
		t.Fatalf("value domains %v %v %v %v", reading.values, switchOn.values, text.values, other.values)
	}
	var ex []HTTPBusinessExample
	for _, g := range []string{"a", "b", "c"} {
		ex = append(ex, HTTPBusinessExample{"meter", g, reading})
	}
	fit := func() *HTTPBusinessModel {
		t.Helper()
		m, err := FitHTTPBusiness(ex, HTTPBusinessOptions{MaxCenters: 1})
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
		ex = append(ex, HTTPBusinessExample{"meter", "d", switchOn})
	}
	if r := fit().Classify(&switchOn); r.Status != HTTPBusinessAmbiguous || r.Mismatch != HTTPBusinessMetric || r.Label != "" {
		t.Fatal("single source", r)
	}
	ex = append(ex, HTTPBusinessExample{"meter", "e", switchOn}, HTTPBusinessExample{"meter", "f", switchOn})
	m = fit()
	for _, o := range []HTTPBusinessObservation{reading, switchOn} {
		if r := m.Classify(&o); r.Label != "meter" || r.Support != 6 || r.Mismatch != 0 {
			t.Fatalf("supported %v got %+v", o.values, r)
		}
	}
	if r := m.Classify(&text); r.Label != "" || r.Mismatch != HTTPBusinessMetric {
		t.Fatal("boolean and text confused", r)
	}
}

func TestBusinessSupportPerPairedKind(t *testing.T) {
	// Four independent templates suffice for the center but neither
	// scalar kind has the required three independent templates.
	text := businessExample(t, businessRequest(`{"metric":"phase","value":"ready"}`))
	flag := businessExample(t, businessRequest(`{"metric":"active","value":true}`))
	ex := []HTTPBusinessExample{
		{"meter", "a", text}, {"meter", "b", text},
		{"meter", "c", flag}, {"meter", "d", flag},
		{"meter", "a", text}, {"meter", "c", flag},
	}
	fit := func() *HTTPBusinessModel {
		t.Helper()
		m, err := FitHTTPBusiness(ex, HTTPBusinessOptions{MaxCenters: 1})
		if err != nil {
			t.Fatal(err)
		}
		checkBusinessStorage(t, m)
		return m
	}
	m := fit()
	for _, o := range []HTTPBusinessObservation{text, flag} {
		r := m.Classify(&o)
		if r.Status != HTTPBusinessAmbiguous || r.Label != "" || r.Support != 4 || r.Mismatch != HTTPBusinessMetric {
			t.Fatalf("insufficient per-kind support %+v", r)
		}
	}
	ex = append(ex, HTTPBusinessExample{"meter", "e", text})
	m = fit()
	if r := m.Classify(&text); r.Label != "meter" || r.Mismatch != 0 {
		t.Fatalf("supported reading %+v", r)
	}
	if r := m.Classify(&flag); r.Label != "" || r.Mismatch != HTTPBusinessMetric {
		t.Fatalf("unsupported reading %+v", r)
	}
}

func TestBusinessTypedCenters(t *testing.T) {
	field := func(content string) HTTPBusinessObservation {
		return businessExample(t, businessRequest(content))
	}
	var ex []HTTPBusinessExample
	for _, g := range []string{"north", "south", "west"} {
		ex = append(ex,
			HTTPBusinessExample{"distance", g, field(`{"metric":"distance","value":42}`)},
			HTTPBusinessExample{"switch", g, field(`{"metric":"online","value":true}`)},
			HTTPBusinessExample{"state", g, field(`{"metric":"stage","value":"green"}`)},
		)
	}
	m, err := FitHTTPBusiness(ex, HTTPBusinessOptions{})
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
	var o HTTPBusinessObservation
	o.complete, o.hasData = true, true
	m := &HTTPBusinessModel{options: HTTPBusinessOptions{MinSimilarity: .1, MinGroups: 2, MinMargin: .02}}
	for i := 0; i < 16; i++ {
		c := businessCenter{label: fmt.Sprint(i / 2), groups: i + 2, cohesion: 1}
		for j := range c.vector {
			c.vector[j] = float32((j*(i+7) + i) % 17)
		}
		scaleBusiness(c.vector[:], 1)
		m.centers = append(m.centers, c)
	}
	// Check all remainders, including a winning center at the tail.
	centers := m.centers
	for count := 1; count <= len(centers); count++ {
		m.centers = centers[:count]
		for _, n := range []int{1, 9, bizSize / 2, bizSize/2 + 1, bizSize} {
			clear(o.vector[:])
			for i := 0; i < n; i++ {
				o.vector[bizSize-1-i] = float32(i%7 + 1)
			}
			scaleBusiness(o.vector[:], 1)
			best, second, at := float32(-1), float32(0), 0
			for i := range m.centers {
				if s := businessCosine(DotSlice(o.vector[:], m.centers[i].vector[:])); s > best {
					best, at = s, i
				}
			}
			for i := range m.centers {
				if m.centers[i].label != m.centers[at].label {
					second = max(second, businessCosine(DotSlice(o.vector[:], m.centers[i].vector[:])))
				}
			}
			got := m.Classify(&o)
			if got.Similarity != best || got.Margin != best-second || got.Support != at+2 {
				t.Fatalf("centers=%d n=%d got %+v want similarity=%g margin=%g index=%d", count, n, got, best, best-second, at)
			}
		}
	}
	o = businessExample(t, businessQuery("q=tea&offset=7"))
	m.centers[0].vector, m.centers[1].vector = o.vector, o.vector
	m.centers[0].values, m.centers[1].values = o.values, o.values
	if r := m.Classify(&o); r.Status != HTTPBusinessMatched || r.Center != 1 {
		t.Fatal(r)
	}
	m.centers[4].vector = o.vector
	m.centers[4].values = o.values
	if r := m.Classify(&o); r.Status != HTTPBusinessAmbiguous || r.Margin != 0 || r.Label != "" || r.Center != 0 {
		t.Fatal(r)
	}
	if a := testing.AllocsPerRun(100, func() { m.Classify(&o) }); a != 0 {
		t.Fatalf("sparse allocs=%g", a)
	}
}

func TestBusinessConcurrentModel(t *testing.T) {
	o := businessExample(t, businessQuery("q=tea&limit=1"))
	m, err := FitHTTPBusiness([]HTTPBusinessExample{{"catalog", "a", o}, {"catalog", "b", o}, {"catalog", "c", o}}, HTTPBusinessOptions{})
	if err != nil {
		t.Fatal(err)
	}
	d, cfg := businessWorker(t)
	for i := 0; i < 4; i++ {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			var w HTTPRegionWorkspace
			for j := 0; j < 15; j++ {
				_, obs, err := d.DetectBusinessInto(businessQuery(fmt.Sprintf("q=tea&limit=%d", j)), cfg, nil, &w)
				if err != nil || m.Classify(&obs).Label != "catalog" {
					t.Fatal(j, err)
				}
			}
		})
	}
}
