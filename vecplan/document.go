package vecplan

import "github.com/yaklang/minirehs/ragel"

// DocumentSourceLimit bounds the optional source-position indexes.
const DocumentSourceLimit = 4 << 20

// DocumentViewLimit is the maximum retained size of a reduced document.
const DocumentViewLimit = 1 << 20

func mustRuns(s ragel.RunSpec) *ragel.RunPlan {
	p, err := ragel.CompileRuns(s)
	if err != nil {
		panic(err)
	}
	return p
}

// Preserve line breaks even in a padded document. The projection budgets
// are independent of the model's selected-window size.
var documentRuns = mustRuns(ragel.RunSpec{
	Trigger: 1024, Keep: 128, Exclude: "\r\n",
	MaxGaps: 4096, MaxView: DocumentViewLimit,
})

func DocumentRuns() *ragel.RunPlan { return documentRuns }

// At the first possible document width the historical model keeps a
// single syntactic interval intact. A split field uses the reduced spelling.
func DocumentSelection() *ragel.ActionSelectionSpec {
	return &ragel.ActionSelectionSpec{Runs: documentRuns, Minimum: 2048, SplitAtMinimum: true, MaxPending: DocumentSourceLimit, Sample: &ragel.ActionSampleSpec{
		Windows: 4, Width: 16384, Radius: 256, Separators: "\n;", Join: "\n", UTF8: true,
		Toggle: 96, Run: 3, Suspend: "\n\x60\x60\x60\n", Resume: "\x60\x60\x60\n",
		MaxSource: DocumentSourceLimit,
	}}
}

var windowRuns = mustRuns(ragel.RunSpec{Trigger: 48, Exclude: "\r\n"})

func WindowRuns() *ragel.RunPlan { return windowRuns }

func FocusWindow() ragel.WindowGate {
	return ragel.WindowGate{MinWidth: 97, FullWidth: 361, Runs: windowRuns}
}

func elementPrefix(end ragel.RegID) *ragel.WindowPrefix {
	return &ragel.WindowPrefix{End: end, MaxInput: 2048, Initial: "<", TailASCII: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_ \t.,!?-", Letters: true, Numbers: true}
}

var elementTail = func() *ragel.TrailingClass {
	p, err := ragel.CompileTrailingClass(*elementPrefix(0))
	if err != nil {
		panic(err)
	}
	return p
}()

// ElementTail shares the local-window alphabet with whole-field decisions.
// A decoded track uses its own boundary and width, but the raw anchor.
func ElementTail() *ragel.TrailingClass { return elementTail }

// LocalWindow declares independent boundaries for per-fragment morphology.
// The whole field retains its own chain ordering and canonical statistics.
func LocalWindow(end ragel.RegID) *ragel.FlowWindowSpec {
	return &ragel.FlowWindowSpec{
		MinOutput: 8, MaxOutput: 512, DefaultBefore: 28, DefaultAfter: 44, LookBack: 96, LookAhead: 128,
		MaxSpan: 256, RepeatedSpan: 80, Keep: 160, BoundaryRun: 8,
		Stops: "\r\n", GroupGap: "\n\n", PairLead: ':', PairTail: "\" ", RightQuote: '"', RightFollowers: ",}]", Escape: '\\', UTF8: true,
		Prefix:         elementPrefix(end),
		MaxDecodeBytes: 8192,
	}
}

// ShortActions binds syntax that is defined only on short spellings.
// Every partition measures its own length, including derived intervals.
func ShortActions(subs ...ragel.SubMachineID) ragel.ActionLimit {
	d := ragel.ActionLimit{Width: 512}
	for _, id := range subs {
		d.Mask |= 1 << id
	}
	return d
}

// PayloadBinding declares the standalone model spelling and independent
// wide index. Diagnostic subscribers may additionally request the complete
// physical field, even when the model selects a reduced spelling.
func PayloadBinding(actions *ragel.FlowActionPlan, sourceContent bool) (ragel.FlowBinding, error) {
	b := TextBinding()
	if sourceContent {
		var err error
		actions, err = actions.WithContent()
		if err != nil {
			return ragel.FlowBinding{}, err
		}
	}
	b.Part, b.GramSample, b.Actions = ragel.FlowContent, PayloadGrams(), actions
	return b, nil
}
