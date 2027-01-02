//go:build minirehs_regions

package secvec_tests

import (
	sv "github.com/yaklang/secvec"

	"testing"
)

func semanticFactsFixture(t testing.TB) (*sv.HTTPDetector, sv.HTTPMultiConfig, *sv.PayloadSemanticRankModel) {
	t.Helper()
	d, err := sv.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := sv.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := semanticFixture()
	teacher, err := sv.DecodePayloadSemanticRankModel(rankSeal(body))
	if err != nil {
		t.Fatal(err)
	}
	return d, cfg, teacher
}
