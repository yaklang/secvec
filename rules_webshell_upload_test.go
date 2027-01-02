//go:build minirehs_regions

package secvec

import (
	"archive/zip"
	"fmt"
	"strings"
	"testing"

	"github.com/yaklang/secvec/vecplan"
)

func TestUploadPathMaskMatchesExactAlphabet(t *testing.T) {
	for i := 0; i < 256; i++ {
		b := []byte{'i', 'm', 'g', byte(i), '.', 'p', 'n', 'g'}
		m := computeBytePresenceMask(b)
		if uploadPathAlphabet(&m) != isURLPathTokenBytes(b) {
			t.Errorf("path alphabet differs for byte %d", i)
		}
	}
}

func TestRuntimeTokensPreserveLeftBoundary(t *testing.T) {
	for _, v := range []string{"reeval.me(x)", "preloadstring(x)(y)", "MYOS.EXECUTE(x)"} {
		b := []byte(v)
		if p := serverScriptProof(b); p.family != "" {
			t.Errorf("borrowed a suffix from an identifier %q: %v", v, p)
		}
	}
	if rtBypass >= 64 {
		t.Fatal("compiled runtime literals exceed the first output word")
	}
}

func TestTrackLiteralRequiresEveryFoldedByte(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  bool
	}{
		{"Content-TYPE", true}, {"type-CONTEN", true}, {"contenttype", false},
		{"content-type text", true}, {"cOntent-tYPe", true},
	} {
		m := computeBytePresenceMask([]byte(tc.value))
		if got := uploadContentType.possible(&m); got != tc.want {
			t.Errorf("literal membership %q got %t want %t", tc.value, got, tc.want)
		}
	}
	// Punctuation also shares bit positions across the uppercase and
	// lowercase halves of the mask, but is always case sensitive.
	tok := newTrackLiteral("{")
	m := computeBytePresenceMask([]byte("["))
	if tok.possible(&m) {
		t.Error("folded punctuation")
	}
}

func TestSmallArchiveManyLocalHeaders(t *testing.T) {
	var data strings.Builder
	z := zip.NewWriter(&data)
	for i := 0; i < 18; i++ {
		if _, err := z.CreateHeader(&zip.FileHeader{Name: fmt.Sprintf("%02d", i), Method: zip.Store}); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	if data.Len() > maxProofBytes {
		t.Fatalf("test fixture exceeds proof limit: %d", data.Len())
	}
	if p := binaryZIPStructuralProof([]byte(data.String())); p.family != "" {
		t.Errorf("valid multi-entry archive classified as %s (%s)", p.family, p.chain)
	}
}

// Independent alphabet oracle for the compiled path projection.
func isURLPathTokenBytes(b []byte) bool {
	for _, c := range b {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '.' && c != '_' && c != '-' && c != '/' && c != '%' && c != '~' {
			return false
		}
	}
	return len(b) > 0
}

func TestProjectedLeafScopes(t *testing.T) {
	for _, tc := range []struct {
		text      string
		directory bool
		repeat    int
	}{
		{"reference/images/image_001.png", false, 2},
		{"Files/a//Tmp/report.csv", true, 1},
		{"tmp/files/item.tar.gz", false, 1},
		{"files.png/tmp/notes.txt", false, 1},
		{"//uploads/", true, 0},
		{"notes/" + strings.Repeat("Ff", 32) + ".log", false, 64},
	} {
		v := artifactPath.Read([]byte(tc.text))
		if got := v.Path.Exports&(1<<(vecplan.PathUploadContext-1)) != 0; got != tc.directory || v.LongestRepeat != tc.repeat {
			t.Errorf("%q got directory=%v repeat=%d", tc.text, got, v.LongestRepeat)
		}
	}
	for _, s := range []string{"image_001.png", "a/b/notes.txt", "archive.part01.tar.gz", strings.Repeat("name.", 20) + "zip", "//home/user/docs/2026-12-26.log"} {
		if p := uploadFilenameProof([]byte(s), false); p.family != "" {
			t.Errorf("unrelated file %q: %v", s, p)
		}
	}
}
