package projector

// Stable indices into the public nested vectors. The external package
// test binds every coordinate here to the existing SecVec definition.
const (
	DimURIPathLike           = 5
	DimStructuredLike        = 4
	Dim2xSuppressProse       = 76
	DimNumericPurity         = 0
	DimAlphaIdentPurity      = 1
	DimHashLike              = 2
	DimB64JWTLike            = 3
	DimNaturalTextLike       = 6
	DimBinaryCtrlRatio       = 7
	TransitionDimCount       = 8
	DimPayloadLenLog         = 8
	DimShannonEntropy        = 9
	DimEntropyJump           = 10
	DimSymbolRichness        = 11
	DimSymbolDensity         = 12
	SketchDimCount           = 12
	DimCaseFlipRate          = 13
	DimRepeatRunRatio        = 14
	DimTokenSwitchRate       = 15
	DimURLEncodeDensity      = 16
	DimNestedEncodeDepth     = 17
	DimQuoteImbalance        = 18
	DimBracketNesting        = 19
	DimCommentNullSignal     = 20
	DimWeirdWhitespace       = 21
	DimEscapeDensity         = 22
	DimHeadTailDiverge       = 23
	DimPrimSQLFunc           = 25
	Dim2xSubSQLiTimeError    = 65
	DimPrimTautology         = 26
	TransitionDimStart       = 40
	SketchDimStart           = 48
	Dim2xSuppressSafeURI     = 80
	Dim2xSuppressCleanStruct = 81
	Dim2xHasHTTPCtx          = 88
)
