//go:build !minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

func registerRegionSketch(*ragel.Builder, *embedRulesSpec) {}
