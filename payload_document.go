package secvec

// PayloadWindowRank contains only the comparison keys of a document
// candidate. Rank is the existing model score, not a probability.
type PayloadWindowRank struct {
	Label                    string
	Rank                     float32
	Alert, Review, Localized bool
}

// WindowRank detaches the coordinates needed for document selection.
func (r *PayloadDetection) WindowRank(rank float32) PayloadWindowRank {
	return PayloadWindowRank{Label: r.Prediction.Label, Rank: rank, Alert: r.Alert, Review: r.Review, Localized: r.Evidence.Localized}
}

// Supersedes reports whether the next candidate wins. Disposition takes
// priority over strength, with stable ties only for plain passes.
func (next PayloadWindowRank) Supersedes(prior PayloadWindowRank) bool {
	alert, review := next.Alert, next.Review

	if alert != prior.Alert {
		return alert
	}
	if review != prior.Review {
		return review
	}
	// The model allows 1e-5 numerical variation in either head (nearHeadTie).
	// For two unlocalized passes with the same label, keep the first window
	// when only the weighted credibility term can distinguish them. Never
	// change the ordering of proofs, alerts or reviews.
	if !alert && !review && !prior.Localized && !next.Localized &&
		prior.Label == next.Label {
		const credibilityRoundoff = .03 * 2e-5
		return next.Rank-prior.Rank > credibilityRoundoff
	}
	return next.Rank > prior.Rank
}
