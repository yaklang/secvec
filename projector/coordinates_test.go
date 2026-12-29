package projector_test

import (
	"testing"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/projector"
)

func TestCoordinates(t *testing.T) {
	for _, c := range []struct {
		name      string
		got, want int
	}{
		{"Dim2xSuppressProse", projector.Dim2xSuppressProse, secvec.Dim2xSuppressProse},
		{"DimStructuredLike", projector.DimStructuredLike, secvec.DimStructuredLike},
		{"DimURIPathLike", projector.DimURIPathLike, secvec.DimURIPathLike},
		{"DimNumericPurity", projector.DimNumericPurity, secvec.DimNumericPurity},
		{"DimAlphaIdentPurity", projector.DimAlphaIdentPurity, secvec.DimAlphaIdentPurity},
		{"DimHashLike", projector.DimHashLike, secvec.DimHashLike},
		{"DimB64JWTLike", projector.DimB64JWTLike, secvec.DimB64JWTLike},
		{"DimNaturalTextLike", projector.DimNaturalTextLike, secvec.DimNaturalTextLike},
		{"DimBinaryCtrlRatio", projector.DimBinaryCtrlRatio, secvec.DimBinaryCtrlRatio},
		{"TransitionDimCount", projector.TransitionDimCount, secvec.TransitionDimCount},
		{"DimPayloadLenLog", projector.DimPayloadLenLog, secvec.DimPayloadLenLog},
		{"DimShannonEntropy", projector.DimShannonEntropy, secvec.DimShannonEntropy},
		{"DimEntropyJump", projector.DimEntropyJump, secvec.DimEntropyJump},
		{"DimSymbolRichness", projector.DimSymbolRichness, secvec.DimSymbolRichness},
		{"DimSymbolDensity", projector.DimSymbolDensity, secvec.DimSymbolDensity},
		{"SketchDimCount", projector.SketchDimCount, secvec.SketchDimCount},
		{"DimCaseFlipRate", projector.DimCaseFlipRate, secvec.DimCaseFlipRate},
		{"DimRepeatRunRatio", projector.DimRepeatRunRatio, secvec.DimRepeatRunRatio},
		{"DimTokenSwitchRate", projector.DimTokenSwitchRate, secvec.DimTokenSwitchRate},
		{"DimURLEncodeDensity", projector.DimURLEncodeDensity, secvec.DimURLEncodeDensity},
		{"DimNestedEncodeDepth", projector.DimNestedEncodeDepth, secvec.DimNestedEncodeDepth},
		{"DimQuoteImbalance", projector.DimQuoteImbalance, secvec.DimQuoteImbalance},
		{"DimBracketNesting", projector.DimBracketNesting, secvec.DimBracketNesting},
		{"DimCommentNullSignal", projector.DimCommentNullSignal, secvec.DimCommentNullSignal},
		{"DimWeirdWhitespace", projector.DimWeirdWhitespace, secvec.DimWeirdWhitespace},
		{"DimEscapeDensity", projector.DimEscapeDensity, secvec.DimEscapeDensity},
		{"DimHeadTailDiverge", projector.DimHeadTailDiverge, secvec.DimHeadTailDiverge},
		{"DimPrimTautology", projector.DimPrimTautology, secvec.DimPrimTautology},
		{"TransitionDimStart", projector.TransitionDimStart, secvec.TransitionDimStart},
		{"SketchDimStart", projector.SketchDimStart, secvec.SketchDimStart},
		{"Dim2xSuppressSafeURI", projector.Dim2xSuppressSafeURI, secvec.Dim2xSuppressSafeURI},
		{"Dim2xSuppressCleanStruct", projector.Dim2xSuppressCleanStruct, secvec.Dim2xSuppressCleanStruct},
		{"Dim2xHasHTTPCtx", projector.Dim2xHasHTTPCtx, secvec.Dim2xHasHTTPCtx},
	} {
		if c.got != c.want {
			t.Errorf("%s is %d, expected %d", c.name, c.got, c.want)
		}
	}
}
