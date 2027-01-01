//go:build !minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

func registerRegionSketch(*ragel.Builder, *embedRulesSpec) {}

func registerRegionEOFGuards(*ragel.Builder, *embedRulesSpec) {}

func registerHTTPPeelCues(*ragel.Builder, *payloadFlagIDs) {}

func registerRegionLiterals(*ragel.Builder) {}

func populateWireGateSummary(ragel.FlowActions, *ragel.StreamStats, *segmentSummary) {}
