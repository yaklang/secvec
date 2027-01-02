package fieldplan

import "github.com/yaklang/minirehs/ragel"

// All one-layer transports use a compiled Minirehs byte action table.
// URI, form, cookie, and permissive container views have different
// contracts for plus, invalid triplets, controls and escaped NULs.
var (
	percentControls = [4]uint64{0xffffffff &^ (1<<'\t' | 1<<'\r' | 1<<'\n'), 1 << 63}
	uriTextPlan     = ragel.CompilePercentPlan(ragel.PercentOptions{RequireUTF8: true, Reject: percentControls})
	formTextPlan    = ragel.CompilePercentPlan(ragel.PercentOptions{PlusAsSpace: true, RequireUTF8: true, Reject: percentControls})
	uriProofPlan    = ragel.CompilePercentPlan(ragel.PercentOptions{PreserveEscapedNUL: true, Reject: percentControls})
	formProofPlan   = ragel.CompilePercentPlan(ragel.PercentOptions{PlusAsSpace: true, PreserveEscapedNUL: true, Reject: percentControls})
	containerPlan   = ragel.CompilePercentPlan(ragel.PercentOptions{AllowMalformed: true})
)

// PercentViews is a copy of the immutable declarations. Each plan
// has its own identity, even when two spellings happen to agree.
type PercentViews struct {
	Controls                                          [4]uint64
	URIText, FormText, URIProof, FormProof, Container *ragel.PercentPlan
}

func PercentDecoders() PercentViews {
	return PercentViews{Controls: percentControls, URIText: uriTextPlan, FormText: formTextPlan, URIProof: uriProofPlan, FormProof: formProofPlan, Container: containerPlan}
}

// Proof selects the exact decoder used for the emitted byte mask and
// the corresponding literal evidence. Only form data folds literal plus.
func (v PercentViews) Proof(form bool) *ragel.PercentPlan {
	if form {
		return v.FormProof
	}
	return v.URIProof
}
