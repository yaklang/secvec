package secvec

type documentRole uint8

const (
	standaloneSegment documentRole = iota
	winningSegment
	representativeSegment
)

// Only the facts of the winning interval survive a document. Combine
// them with the same cross-interval observations in both projection modes.
type documentAdjustment struct {
	kind                                   documentRole
	profile                                SensitivityProfile
	minJS, source                          float32
	article, articleEvidence, outer, clean bool
}

func (d documentAdjustment) apply(baseVec *PVec2x) (genre string) {
	switch d.kind {
	case standaloneSegment:
		return ""
	case winningSegment:
		for d := Dim2xSuppressProse; d <= Dim2xSuppressCleanStruct; d++ {
			baseVec[d] = 0
		}
		baseVec[DimNaturalTextLike] *= 0.12
		baseVec[DimStructuredLike] *= 0.15
		if baseVec[Dim2xMultiPrimConfirm] < 0.85 {
			baseVec[Dim2xMultiPrimConfirm] = 0.85
		}

		return "attack"
	}
	profile, authenticArticle, outerDocJSON, lexClean := d.profile, d.article, d.outer, d.clean
	switch {
	case d.minJS >= 0.45 && d.minJS >= d.source:
		genre = "minified_js"
		if profile != SensitivityStrict {
			dampBenignDocumentPrimitives(baseVec)
		}
		if sc := clamp01(float64(d.minJS)*0.35 + 0.65); sc > baseVec[Dim2xSuppressMinifiedJS] {
			baseVec[Dim2xSuppressMinifiedJS] = sc
		}
	case d.source >= 0.45:
		genre = "source_code"
		if profile != SensitivityStrict {
			dampBenignDocumentPrimitives(baseVec)
		}
		if sc := clamp01(float64(d.source)*0.35 + 0.65); sc > baseVec[Dim2xSuppressSourceCode] {
			baseVec[Dim2xSuppressSourceCode] = sc
		}
	case authenticArticle && d.articleEvidence:
		genre = "tech_article"
		if profile != SensitivityStrict {
			dampBenignDocumentPrimitives(baseVec)
			baseVec[DimURIPathLike] = 0
		}
		if baseVec[DimNaturalTextLike] < 0.82 {
			baseVec[DimNaturalTextLike] = 0.82
		}
		if baseVec[Dim2xSuppressArticleHTML] < 0.96 {
			baseVec[Dim2xSuppressArticleHTML] = 0.96
		}
		if baseVec[Dim2xSuppressProse] < 0.92 {
			baseVec[Dim2xSuppressProse] = 0.92
		}
	case (outerDocJSON || baseVec[DimStructuredLike] >= 0.80) && lexClean:
		genre = "structured"
		if profile != SensitivityStrict {
			dampBenignDocumentPrimitives(baseVec)
		}
		if baseVec[DimStructuredLike] < 0.94 {
			baseVec[DimStructuredLike] = 0.94
		}
		if baseVec[Dim2xSuppressCleanStruct] < 0.92 {
			baseVec[Dim2xSuppressCleanStruct] = 0.92
		}
	case baseVec[Dim2xSuppressCleanStruct] >= 0.70 && !outerDocJSON:
		genre = "structured"
	default:
		genre = "prose"
		if authenticArticle && profile != SensitivityStrict {
			dampBenignDocumentPrimitives(baseVec)
			baseVec[DimURIPathLike] = 0
			if baseVec[DimNaturalTextLike] < 0.82 {
				baseVec[DimNaturalTextLike] = 0.82
			}
			if baseVec[Dim2xSuppressProse] < 0.94 {
				baseVec[Dim2xSuppressProse] = 0.94
			}
		}
	}

	if profile == SensitivityCodeAndDocSafe {
		for d := Dim2xSuppressProse; d <= Dim2xSuppressArticleHTML; d++ {
			if baseVec[d] > 0.50 {
				baseVec[d] = clamp01(float64(baseVec[d]) * 1.15)
			}
		}
	}

	return genre
}
