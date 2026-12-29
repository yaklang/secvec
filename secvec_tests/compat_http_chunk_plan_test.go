package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec/plans"
)

func TestTrailerIdentityUsesCompleteNames(t *testing.T) {
	allowed := 0
	for id := uint16(1); plans.RequestHeaderPlan().Name(id) != ""; id++ {
		name := plans.RequestHeaderPlan().Name(id)
		if !plans.ForbiddenTrailer(id) {
			allowed++
		}
		key := []byte(name)
		if info := plans.RequestHeaderPlan().Identify(key); info.ID != id || plans.ForbiddenTrailer(id) != plans.ForbiddenTrailerName(key) {
			t.Errorf("inconsistent identity for %q", name)
		}
	}
	if allowed == 0 {
		t.Fatal("no ordinary names left")
	}
	for _, key := range []string{"Host", "cOoKie", "tE", "Content-Length", "X-REAL-IP"} {
		if !plans.ForbiddenTrailerName([]byte(key)) {
			t.Errorf("missing %s", key)
		}
	}
	for _, key := range []string{"Date", "Accept", "Via", "Keep-Alive", "X-Request", "Accept-Language", "Host:extra", "TE ", "", "Host\x00"} {
		if plans.ForbiddenTrailerName([]byte(key)) {
			t.Errorf("unexpected %s", key)
		}
	}
}
