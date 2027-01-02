package vecplan

import "github.com/yaklang/minirehs/ragel"

// RankedValueActions requests the raw counts and decoded category changes
// of a short terminal. Use the same width bound as the text rollup.
// Segments and document selection have no consumer in this subscription.
func RankedValueActions() ragel.FlowActionSpec {
	return ragel.FlowActionSpec{MaxBytes: 64, Options: ragel.StreamOptions{
		EnableInlineDecode: true, MaxDecodeBytes: 64, SkipLegacyMaterialize: true,
	}}
}
