//go:build !minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

func registerRegionSketch(*ragel.Builder, *embedRulesSpec) {}

func registerRegionEOFGuards(*ragel.Builder, *embedRulesSpec) {}

func registerHTTPPeelCues(*ragel.Builder, *payloadFlagIDs) {}

func registerRegionLiterals(*ragel.Builder) {}

func registerColdProofRules(*ragel.Builder, *embedRulesSpec) {}

func populateWireGateSummary(ragel.FlowActions, *ragel.StreamStats, *segmentSummary) {}

func evalBase64VariantFallback(*scalarBase64ProveState, *ragel.ActionCtx, []byte, *[4]uint64) int32 {
	return 0
}

func matchJSONDeserValue(string, bool) bool { return false }

func matchJSONDeserValueMasked(string, bool, *[4]uint64) bool { return false }
