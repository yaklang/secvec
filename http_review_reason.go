//go:build minirehs_regions

package secvec

// HTTPReviewReason is a set of simultaneous reasons for a final REVIEW.
// Count a request only once when computing total intervention cost. These
// flags are diagnostics. They never authorize bypass or change a score.
type HTTPReviewReason uint16

const (
	ReviewCoverageIncomplete HTTPReviewReason = 1 << iota
	ReviewProtocolAmbiguous
	ReviewBudgetExceeded
	ReviewUnsupportedEncoding
	ReviewEvidenceConflict
	ReviewFieldSelectionLoss
	ReviewUnknownContent
	ReviewBusinessMismatch
	ReviewModelUncertain
	ReviewCredentialIntegrity
	ReviewEncodingAnomaly
	ReviewInputMissing
)

// CompleteReview reports a final detector REVIEW whose input was completely
// scanned without any protocol, container, coding, or budget coverage gap.
func (r *HTTPDetection) CompleteReview() bool {
	return r.Review && !r.Incomplete && r.Regions.CoverageIssues() == 0
}

// ReviewReasons derives an explanation while the detection still owns
// its borrowed fields. A zero mask only means no review is pending. An
// alert may itself have incomplete coverage. Check Incomplete separately.
func (r *HTTPDetection) ReviewReasons() (why HTTPReviewReason) {
	if !r.Review {
		return 0
	}
	issues := r.Regions.CoverageIssues()
	if r.Incomplete {
		why |= ReviewCoverageIncomplete
	}
	if issues&HTTPInputMissing != 0 {
		why |= ReviewInputMissing
	}
	if issues&(HTTPAmbiguousTarget|HTTPMalformedHeader|HTTPBodyLengthMismatch|HTTPFramingConflict|HTTPTransferCoding|HTTPChunkFraming) != 0 {
		why |= ReviewProtocolAmbiguous
	}
	if issues&(HTTPMultipartFraming|HTTPJSONFraming|HTTPRPCFraming) != 0 {
		why |= ReviewUnknownContent
	}
	if issues&(HTTPFieldLimit|HTTPPayloadLimit|HTTPBodyDecodeLimit|HTTPFieldDecodeLimit|HTTPMediaLimit|HTTPJSONDepthLimit|HTTPBulkBusy) != 0 {
		why |= ReviewBudgetExceeded
	}
	if issues&HTTPUnsupportedCoding != 0 {
		why |= ReviewUnsupportedEncoding
	}
	if issues&HTTPCharsetError != 0 || issues&HTTPContentCoding != 0 && issues&HTTPUnsupportedCoding == 0 ||
		r.Signals&(HTTPUnusualEncoding|HTTPNestedURLEncoding|HTTPRepeatedInvalidEncoding) != 0 {
		why |= ReviewEncodingAnomaly
	}
	if issues&HTTPSelectionLimit != 0 || r.Regions.MaxDeselected >= minHTTPValueRank {
		why |= ReviewFieldSelectionLoss
	}
	if (r.Signals|r.PolicyViolation)&httpProfileFlags != 0 {
		why |= ReviewBusinessMismatch
	}
	if r.Outcome == HTTPReviewPending {
		why |= ReviewModelUncertain
	}
	for i := range r.Regions.Fields {
		v := &r.Regions.Fields[i].Vector
		if v[Dim2xSubAuthJWTTamper] >= minHTTPValueRisk {
			why |= ReviewCredentialIntegrity
		}
	}
	if r.Signals&(HTTPProxyReport|HTTPUploadMarkup) != 0 || r.Outcome == HTTPReviewProtected && r.BaseAlert && !r.Incomplete {
		why |= ReviewEvidenceConflict
	}
	if why == 0 {
		why = ReviewUnknownContent
	}
	return
}
