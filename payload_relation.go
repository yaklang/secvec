package secvec

import (
	"github.com/yaklang/secvec/projector"
)

// Only the final decision may use a placement proof. Preserve the original
// lexical evidence, category counts, vector and classifier prediction.
type labelPlacement = projector.LabelPlacement

const (
	noPlacement = projector.NoPlacement
	wordList    = projector.WordList
	tagList     = projector.TagList
	caption     = projector.Caption
)

const (
	operandHints uint64 = 1<<(DimPrimCmdShellMeta-24) | 1<<(DimPrimCmdBinOS-24) | 1<<(Dim2xSubCMDiUnix-24)
	timerHints   uint64 = 1<<(DimPrimSQLFunc-24) | 1<<(Dim2xSubSQLiTimeError-24)
)
