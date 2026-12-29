package vecplan

import "github.com/yaklang/minirehs/ragel"

const (
	Call        ragel.FactID = 1
	NetworkCall ragel.FactID = 2
)

// Only a completed group with a matching local head makes a relation.
// An isolated network word and a later unrelated call cannot compose.
func structures() *ragel.IslandSpec {
	return &ragel.IslandSpec{
		Sequences: []ragel.GroupSequence{
			{ID: Call, Open: '(', Gap: " \t\r\n\v\f", MaxGap: 64},
		},
		Relations: []ragel.HeadRelation{
			{ID: NetworkCall, Ref: Call, RequireAll: Network | Callable},
		},
	}
}
