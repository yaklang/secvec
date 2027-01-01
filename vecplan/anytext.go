// Package vecplan declares text features. It does not interpret protocol
// framing or assign a verdict to a word, tag or structural match.
package vecplan

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// AnyText is the shared, immutable lexical plan for an unconstrained field.
// Framing plans select a spelling with View at compile time.
func AnyText() *ragel.GrammarPlan { return textViews[ragel.RawView] }

func View(v ragel.GrammarView) *ragel.GrammarPlan { return textViews[v] }

// DetectorView returns a compiled field grammar for internal HTTP detection
// with unsubscribed expression and island analyzers omitted at compile time.
func DetectorView(v ragel.GrammarView) *ragel.GrammarPlan { return detectorViews[v] }

// CompileDetectorSurfaceWords compiles a minimal Surface + selector-words plan
// preserving surface fence/block markers without unsubscribed lexical keywords.
func CompileDetectorSurfaceWords(selectors []ragel.Word) (*ragel.GrammarPlan, error) {
	words, err := ragel.JoinWords(surfaceWords(), selectors)
	if err != nil {
		return nil, err
	}
	return ragel.CompileSchema(ragel.Schema{Words: words, Surface: surface()})
}

// HeaderSurfaceWords exposes only the text features of a header value.
func HeaderSurfaceWords() *ragel.GrammarPlan { return headerSurfaceWordsPlan }

// CompileSurfaceWords binds a caller's field selectors and text features
// to a single lexical stream, including non-closing prefix observations.
func CompileSurfaceWords(selectors []ragel.Word) (*ragel.GrammarPlan, error) {
	words, err := keywords()
	if err != nil {
		return nil, err
	}
	words, err = ragel.JoinWords(words, selectors)
	if err != nil {
		return nil, err
	}
	return ragel.CompileSchema(ragel.Schema{Words: words, Surface: surface()})
}

// BodySurface is a minimal Surface-only plan for raw HTTP body/opaque regions
// that always project their 128d vector through FlowActionPlan.
func BodySurface() *ragel.GrammarPlan { return bodySurfacePlan }

var (
	headerSurfaceWordsPlan = func() *ragel.GrammarPlan {
		p, err := CompileSurfaceWords(nil)
		if err != nil {
			panic(err)
		}
		return p
	}()
	bodySurfacePlan = func() *ragel.GrammarPlan {
		s := surface()
		s.Markers = 0
		s.Interior = 0
		p, err := ragel.CompileSchema(ragel.Schema{
			Surface: s,
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
)

var textColumn = fieldplan.TextBinding()

// TextBinding shares the recognizers and accumulator of AnyText with
// protocol consumers. The caller may specialize the part and the role.
func TextBinding() ragel.FlowBinding { return textColumn }

// DetectorTextBinding returns the minimal scalar terminal binding used by
// internal HTTP detection views whose non-scalar fields always run actions.
func DetectorTextBinding() ragel.FlowBinding { return fieldplan.DetectorBinding() }

var textViews = func() (views [4]*ragel.GrammarPlan) {
	p, err := Compile(ragel.GrammarLimits{})
	if err != nil {
		panic(err)
	}
	for v := range views {
		views[v], err = p.WithView(ragel.GrammarView(v))
		if err != nil {
			panic(err)
		}
	}
	return
}()

var detectorViews = func() (views [4]*ragel.GrammarPlan) {
	words, err := keywords()
	if err != nil {
		panic(err)
	}
	terminal := DetectorTextBinding()
	expr := expressions()
	expr.OverflowOnly = true
	expr.CallGapMax = 64
	p, err := ragel.CompileSchema(ragel.Schema{
		Terminal:   &ragel.TerminalSpec{Forms: terminal.Forms, Word: terminal.WholeWord, Rollup: terminal.Rollup, RetireOnDead: true},
		Words:      words,
		Surface:    surface(),
		Expression: expr,
		Grammar: ragel.Grammar{Triggers: []ragel.Trigger{
			{When: ragel.Always(), Enable: ragel.ProjectExpression},
		}},
	})
	if err != nil {
		panic(err)
	}
	for v := range views {
		views[v], err = p.WithView(ragel.GrammarView(v))
		if err != nil {
			panic(err)
		}
	}
	return
}()

func Compile(limits ragel.GrammarLimits) (*ragel.GrammarPlan, error) {
	return compileText(limits, TextBinding())
}

func compileText(limits ragel.GrammarLimits, terminal ragel.FlowBinding) (*ragel.GrammarPlan, error) {
	words, err := keywords()
	if err != nil {
		return nil, err
	}
	return ragel.CompileSchema(ragel.Schema{
		Terminal: &ragel.TerminalSpec{Forms: terminal.Forms, Word: terminal.WholeWord, Rollup: terminal.Rollup},
		Words:    words, Islands: structures(), Surface: surface(), Expression: expressions(), Limits: limits,
		Grammar: ragel.Grammar{Triggers: []ragel.Trigger{
			{When: ragel.Always(), Enable: ragel.ProjectIslands},
		}},
	})
}

// Payload commits one independent field. Protocol consumers bind AnyText
// directly to their framing cursor and never call Payload on a sub-slice.
func Payload(raw []byte) ragel.FieldFacts {
	var stream ragel.GrammarStream
	stream.Reset(AnyText(), nil)
	_ = stream.Begin(1, 0)
	_ = stream.Feed(raw)
	f, _ := stream.End()
	return f
}

// RankedTextForms selects the only raw forms that can supply a committed
// terminal projection to a ranked slot. Grammar evidence remains independent.
const RankedTextForms = fieldplan.TextGroupPrefix | fieldplan.TextPhrase | fieldplan.TextPlusPhrase | fieldplan.TextEscapedPhrase
