//go:build !minirehs_regions

package secvec

import (
	"errors"
	"io"

	"github.com/yaklang/minirehs/morpheme"
)

// DiagnoseHTTPIslands requires the minirehs_regions build tag for full HTTP dissection;
// without it, it falls back to payload-level diagnosis on the raw bytes.
func DiagnoseHTTPIslands(rawHTTP []byte, expected string) (IslandSingleDiagReport, error) {
	return DiagnosePayloadIslands(rawHTTP, morpheme.ModeHTTPField, expected)
}

// ProfileHTTPIslandCorpus requires -tags minirehs_regions for multi-field HTTP dissection.
func ProfileHTTPIslandCorpus(_ io.Reader, _ string, _ bool, _ bool) (IslandCorpusProfileReport, error) {
	return IslandCorpusProfileReport{}, errors.New("secvec: ProfileHTTPIslandCorpus requires -tags minirehs_regions")
}

func hasACEDPrefix(b []byte) bool {
	return len(b) >= 4 && (b[0]|0x20) == 'a' && (b[1]|0x20) == 'c' && (b[2]|0x20) == 'e' && (b[3]|0x20) == 'd'
}

func classicalKeyMayChangeView(name string) bool {
	java, dollar := isPolymorphicTypeKeyName(name)
	return java || dollar || len(name) >= 9 && hasPrototypePollutionPath(name)
}

// DiagnoseHTTPIslandsWithFraming retains the payload fallback for default
// inputs. An explicitly requested HTTP contract needs the HTTP detector.
func DiagnoseHTTPIslandsWithFraming(rawHTTP []byte, expected string, framing HTTPFramingOptions) (IslandSingleDiagReport, error) {
	if framing != (HTTPFramingOptions{}) {
		return IslandSingleDiagReport{}, errors.New("secvec: HTTP diagnostic framing requires -tags minirehs_regions")
	}
	return DiagnoseHTTPIslands(rawHTTP, expected)
}

// ProfileHTTPIslandCorpusWithFraming also requires the HTTP detector.
func ProfileHTTPIslandCorpusWithFraming(r io.Reader, format string, verifyOracle, compareLegacy bool, _ HTTPFramingOptions) (IslandCorpusProfileReport, error) {
	return ProfileHTTPIslandCorpus(r, format, verifyOracle, compareLegacy)
}
