//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/secvec"
	"reflect"
	"testing"
)

// The image is verified metadata. Its two siblings are URL targets and
// still need model review even when the first field is already resolved.
func TestHTTPShadowVerifiedReview(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	var ref secvec.HTTPRegionWorkspace
	defer ref.Close()
	raw := verifiedReviewRequest()
	want, err := d.DetectInto(raw, cfg, nil, &ref)
	if err != nil || !want.BaseAlert || want.Outcome != secvec.HTTPReviewPassed || want.Alert || want.Review || want.Incomplete ||
		want.ReviewFields != 2 || want.ReviewTrees == 0 {
		t.Fatalf("ordinary review outcome=%d fields=%d, err=%v", want.Outcome, want.ReviewFields, err)
	}
	for _, input := range []secvec.HTTPInputState{secvec.HTTPInputComplete, secvec.HTTPInputPartial, secvec.HTTPInputComplete} {
		got, shadow, err := d.ShadowInto(raw, cfg, nil, w, secvec.HTTPShadowOptions{Input: input, Scores: true})
		if err != nil || !reflect.DeepEqual(want, got) {
			t.Fatalf("shadow review outcome=%d fields=%d, want %d/%d, err=%v", got.Outcome, got.ReviewFields, want.Outcome, want.ReviewFields, err)
		}
		if input == secvec.HTTPInputPartial && shadow.Action != secvec.HTTPReview || input == secvec.HTTPInputComplete && shadow.Action != secvec.HTTPAllow {
			t.Fatalf("input=%d action=%v", input, shadow.Action)
		}
	}
}
