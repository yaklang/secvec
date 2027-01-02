package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec/vecplan"
)

func TestPathMaskAndSuffixViews(t *testing.T) {
	p := vecplan.WholePathMask()
	if p != vecplan.WholePathMask() {
		t.Fatal("path mask rebuilt")
	}
	for _, tc := range []struct {
		path string
		want uint64
	}{
		{"/assets/main.CSS", 1 << vecplan.PathStatic}, {"/login", 1 << vecplan.PathAuth},
		{"/.well-known/file", 1<<vecplan.PathKnownDir | 1<<vecplan.PathHidden},
		{"/upload/thumb.php", 1<<vecplan.PathUpload | 1<<vecplan.PathDynamic | 1<<vecplan.PathAdmin},
		{"/private/.ENV", 1<<vecplan.PathDebug | 1<<vecplan.PathPrivateTarget | 1<<vecplan.PathSensitiveSuffix},
		{"/name;ROLE=admin", 1<<vecplan.PathPrivilege | 1<<vecplan.PathSeparator},
	} {
		lo, _ := p.MatchesString(tc.path)
		if lo&tc.want != tc.want {
			t.Fatalf("path %q mask %x missing %x", tc.path, lo, tc.want&^lo)
		}
	}
	for _, v := range vecplan.OverlongSpellings() {
		lo, _ := p.MatchesString(v)
		if lo&(1<<vecplan.PathWireAnomaly) == 0 {
			t.Fatal("missing shared spelling")
		}
	}
}
