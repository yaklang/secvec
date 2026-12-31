package plans

import (
	"sync"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// Record extensions are selected by an explicit media/framing declaration.
// They must not silently change the default JSON string grammar.
const (
	JSONInText       JSONFormat = 2
	JSONContainers   JSONFormat = 3
	JSONSingleQuotes JSONFormat = 1 << 4
	JSONBareKeys     JSONFormat = 1 << 5
	JSONDepthLimit              = 128
)

type recordSubscription struct {
	once sync.Once
	plan *ragel.JSONContainerPlan
}

var recordSubscriptions [64]recordSubscription

// JSONRecords selects a bounded, immutable event plan for an independent
// document. Marking controls and materializing token classes are independent
// subscriptions. No alternate framing is tried on syntax failure.
func JSONRecords(f JSONFormat, boundaries, marks bool) *ragel.JSONContainerPlan {
	if f&^(JSONBareKeys|JSONSingleQuotes|3) != 0 {
		panic("plans: unknown JSON record format")
	}
	id := int(f)
	if boundaries {
		id |= 4
	}
	if marks {
		id |= 8
	}
	sub := &recordSubscriptions[id]
	sub.once.Do(func() {
		records := [...]ragel.JSONRecords{ragel.JSONSingle, ragel.JSONLines, ragel.JSONTextLines, ragel.JSONContainers}
		plan, err := ragel.CompileJSONContainer(ragel.JSONContainerSpec{
			Keys: JSONKeys(), Strings: JSONValues(), Scalars: JSONNumbers(), Paths: true, RecoverKeys: true,
			KeySpelling: vecplan.NameSpelling(), CheckDelimiters: true, TextMarks: marks, BoundariesOnly: boundaries,
			Records: records[f&3], SingleQuotes: f&JSONSingleQuotes != 0, BareKeys: f&JSONBareKeys != 0,
			MaxKeyBytes: 256, MaxStringBytes: 256,
			Limits: ragel.GrammarLimits{Depth: JSONDepthLimit, Events: 64 << 20, DerivedBytes: 64 << 20},
		})
		if err != nil {
			panic(err)
		}
		sub.plan = plan
	})
	return sub.plan
}
