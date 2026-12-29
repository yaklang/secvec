package secvec

import (
	"path/filepath"
	"strings"
	"testing"
)

// Inspect every build variant. A later platform or diagnostic file must
// not put the detector, policy code or a second scanner into the compiler.
func declarationSources(t *testing.T) []string {
	t.Helper()
	var all []string
	for _, dir := range []string{"internal/fieldplan", "plans", "plans/cookie", "vecplan"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		before := len(all)
		for _, f := range files {
			if !strings.HasSuffix(f, "_test.go") {
				all = append(all, f)
			}
		}
		if len(all) == before {
			t.Fatalf("missing declarations in %s", dir)
		}
	}
	return all
}
