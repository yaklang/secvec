package triage

import (
	"testing"

	"github.com/yaklang/secvec"
)

func TestCalibrationRequiresIndependentContrast(t *testing.T) {
	for _, tc := range []struct {
		path               *secvec.FieldExecution
		compared, separate bool
		want               string
	}{
		{nil, false, false, "needs_contrast"},
		{nil, true, false, "check_representation"},
		{&secvec.FieldExecution{ZeroSignal: true, Route: "pre_stream"}, true, true, "check_field_route"},
		{&secvec.FieldExecution{Minirehs: true, Route: "stream"}, true, true, "contrast_separable"},
	} {
		status, action := CalibrationAdvice(tc.path, tc.compared, tc.separate)
		if status != tc.want || action == "" {
			t.Errorf("got %q, want %q", status, tc.want)
		}
	}
}
