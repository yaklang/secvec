package vecplan

import "github.com/yaklang/minirehs/ragel"

// Derived labels share structural validation with the ordinary record
// subscription. Cookie and header consumers additionally require a flat
// envelope; the short admission grammar admits scalar counters only.
func ArgumentRecordShapes() (*ragel.TrackClassifier, error) {
	const atom = `"[A-Za-z_][A-Za-z_0-9.-]*":(?:[0-9]+|true|false|null)`
	d, err := ragel.CompileASCIIClassifier([]string{
		`\{[^{}\[\]]*\}`,
		`\{` + atom + `(?:,` + atom + `)*\}`,
	}, 128)
	if err != nil {
		return nil, err
	}
	return ragel.CompileTrackClassifier(d, ragel.TrackMaskRaw, 0)
}
