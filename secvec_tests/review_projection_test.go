//go:build minirehs_regions

package secvec_tests

import (
	"os"
	"path/filepath"
	"testing"
)

func reviewAsset(t testing.TB, kind string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "assets", "http_"+kind+".svhf"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}
