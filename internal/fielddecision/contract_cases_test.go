package fielddecision_test

import (
	"errors"
	"strings"
	"testing"
	"testing/fstest"
)

const decisionFacts = `package fielddecision

type Role uint8
type Span struct{ From, To uint32 }
type Hit struct{ Span; Role Role; Weight int16 }
type Facts struct {
	Top [3]Hit
	Flags [2]uint64
	Order [3]Role
	Ready bool
}
type View = Facts
type Outcome uint8
const (
	Pending Outcome = iota
	Complete
)
type Label string
const title Label = "complete" + "-view"

func (h Hit) weight() int {
	if h.From >= h.To { return 0 }
	return max(0, int(h.Weight))
}
`

const decisionLogic = `package fielddecision

func score(f View) int {
	sum := 0
	for i, h := range f.Top {
		if f.Order[i] == h.Role && f.Flags[0] & (1 << h.Role) != 0 {
			sum += Hit.weight(h)
		}
	}
	return min(sum, len(f.Top)*100)
}
func decide(f Facts) (Outcome, Label) {
	if f.Ready && (score)(f) > f.Top[0].weight() {
		return Complete, title
	}
	return Pending, Label("pending")
}
func Decide(f Facts) (Outcome, Label) { return decide(f) }

type Projection struct { Code Outcome; Evidence [2]Span; Confidence float32 }
func project(h Hit) Projection {
	out := Projection{Evidence: [2]Span{h.Span}}
	switch v := h.weight(); {
	case v > 0:
		out.Code, out.Confidence = Complete, float32(v)/100
	default:
		out.Code = Pending
	}
	return out
}
`

func shadowDecisions() fstest.MapFS {
	return fstest.MapFS{
		"facts.go":        {Data: []byte(decisionFacts)},
		"decide.go":       {Data: []byte(decisionLogic)},
		"support_test.go": {Data: []byte("package fielddecision_test\nimport _ \"strings\"")},
	}
}

func TestDecisionContractValueComposition(t *testing.T) {
	if err := checkDecisions(shadowDecisions()); err != nil {
		t.Fatal(err)
	}
	if err := checkDecisions(fstest.MapFS{}); !errors.Is(err, errNoDecisions) {
		t.Fatalf("empty input should not certify a package: %v", err)
	}
}

// Insert one well-formed shadow source at a time. An unrelated parser or
// type error is not evidence that the intended guard fired.
func TestDecisionContractRejectsBackdoors(t *testing.T) {
	for _, tc := range []struct{ name, source, reason string }{
		{"old callback", "func visit(i int, raw []byte, apply func([]byte) bool) bool { return apply(raw) }", "non-fact input"},
		{"rescan", `import lookup "strings"
func search(raw string) bool { return lookup.Contains(raw, "spring") }`, "production import"},
		{"side effect import", `import _ "bytes"`, "production import"},
		{"receiver", "func (h *Hit) alias() int { return int(h.Role) }", "non-fact receiver"},
		{"nested raw", "type Text = string; type Inner struct { Raw Text }; type More [2]Inner", "non-fact type Inner"},
		{"string alias", "type Text = string; func read(x Text) int { return len(x) }", "non-fact input"},
		{"pointer", "func alias(h Hit) *Span { return &h.Span }", "non-fact result"},
		{"local pointer", "func local(h Hit) bool { p := &h; return p.Role != 0 }", "non-fact expression"},
		{"byte buffer", "type Bytes [8]uint8", "non-fact type"},
		{"rune buffer", "type Chars [8]rune", "non-fact type"},
		{"container", "type Options struct { Hits map[Role]Hit }", "non-fact type"},
		{"channel", "func read(ch <-chan uint) uint { return <-ch }", "non-fact input"},
		{"interface", "type Reader interface { Read() int }", "non-fact type"},
		{"empty interface", "func read(x any) bool { return x!=nil }", "non-fact input"},
		{"generic", "func passthrough[T any](v T) T { return v }", "open type parameters"},
		{"callback", "func accept(cb func(Facts) int, f Facts) int { return cb(f) }", "non-fact input"},
		{"bound method", "func apply(h Hit) int { fn := h.weight; return fn() }", "non-fact expression"},
		{"function value", "func apply(f Facts) int { fn := score; return fn(f) }", "non-fact expression"},
		{"closure", "func apply(f Facts) int { inner := func() int { return score(f) }; return inner() }", "closure"},
		{"global", "var state uint; func read() uint { return state }", "mutable package state"},
		{"method expression", "func apply(f Hit) int { fn := Hit.weight; return fn(f) }", "non-fact expression"},
		{"closure invoked", "func apply(f Facts) int { return func() int { return score(f) }() }", "indirect call"},
		{"empty raw", "func apply() bool { var raw []byte; return raw == nil }", "non-fact local"},
		{"string receiver", "func (l Label) lookup() byte { return l[0] }", "non-fact receiver"},
		{"alias array", "type Fragment = byte; type Text = [32]Fragment", "non-fact type Text"},
		{"variadic", "func apply(values ...Role) int { return len(values) }", "non-fact input"},
		{"external", "func external(Facts) bool", "external or init"},
		{"init", "func init() {}", "external or init"},
		{"hidden search", `func (f Facts) secondary() int { for i := range "calendar" { if i==int(f.Top[0].Role){ return i } }; return 0 }`, "non-fact expression"},
		{"sliced facts", "func view(f Facts) int { return len(f.Top[:]) }", "non-fact expression"},
		{"dynamic label", "func label(k Role) string { return string(rune(k)) }", "non-fact expression"},
		{"label read", "func note() string {return string(title)}; func first() byte {return note()[0]}", "non-fact expression"},
		{"effect", "func show(v uint32) { println(v) }", "indirect call or effectful builtin"},
		{"worker", "func run(f Facts) { go score(f) }", "asynchronous"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := shadowDecisions()
			dir["extra.go"] = &fstest.MapFile{Data: []byte("package fielddecision\n" + tc.source)}
			err := checkDecisions(dir)
			if err == nil || !strings.Contains(err.Error(), "extra.go:") || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("expected %q from shadow file, got %v", tc.reason, err)
			}
		})
	}
}

// Keep the public signature and the first two calls unchanged. Only the
// leaf adapter gains access to the former visitor's input.
func TestDecisionContractTransitiveAdapter(t *testing.T) {
	dir := shadowDecisions()
	dir["decide.go"].Data = []byte(strings.Replace(decisionLogic, "sum := 0", "sum := f.adjustment()", 1))
	dir["method.go"] = &fstest.MapFile{Data: []byte(`package fielddecision
func (f Facts) adjustment() int { return adjust(f.Top[0]) }`)}
	leaf := &fstest.MapFile{Data: []byte(`package fielddecision
func adjust(h Hit) int { return h.weight() }`)}
	dir["adapter.go"] = leaf
	if err := checkDecisions(dir); err != nil {
		t.Fatal(err)
	}
	leaf.Data = []byte(`package fielddecision
func adjust(h Hit) int { return visit(int(h.From), nil) }
func visit(i int, raw []byte) int { return i + len(raw) }`)
	err := checkDecisions(dir)
	if err == nil || !strings.Contains(err.Error(), "adapter.go:3:") || !strings.Contains(err.Error(), "non-fact input to visit") {
		t.Fatalf("legacy visitor in a local helper was not identified: %v", err)
	}
}
