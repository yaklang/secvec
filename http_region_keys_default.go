//go:build !minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

func registerRegionSketch(*ragel.Builder, *embedRulesSpec) {}

func registerRegionEOFGuards(*ragel.Builder, *embedRulesSpec) {}

func registerHTTPPeelCues(*ragel.Builder, *payloadFlagIDs) {}

func registerRegionLiterals(*ragel.Builder) {}

func registerFieldObservers(*ragel.Builder) {}
func listingSignal(ragel.FlowOutput, ragel.FlowActions, ragel.FlowPart) (bool, uint32) {
	return false, 0
}
