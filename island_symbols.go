package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

const wideTag = vecplan.IslandWideTag

func islandSymbolPlan(mode morpheme.InputMode) *ragel.SymbolPlan {
	switch mode {
	case morpheme.ModeQuery, morpheme.ModeForm:
		return vecplan.IslandSymbols(vecplan.SymbolsForm)
	case morpheme.ModeJSON:
		return vecplan.IslandSymbols(vecplan.SymbolsString)
	case morpheme.ModePayload:
		return vecplan.IslandSymbols(vecplan.SymbolsPayload)
	default:
		return vecplan.IslandSymbols(vecplan.SymbolsPlain)
	}
}

var islandSources = vecplan.IslandSources(islandActivation, secVecSQLExprPlan)

func islandSource(mode morpheme.InputMode) *ragel.SourcePlan {
	switch mode {
	case morpheme.ModeQuery, morpheme.ModeForm:
		return islandSources[vecplan.SymbolsForm]
	case morpheme.ModeJSON:
		return islandSources[vecplan.SymbolsString]
	default:
		return islandSources[vecplan.SymbolsPlain]
	}
}
