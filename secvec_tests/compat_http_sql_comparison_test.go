//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestScreenQuotedComparison(t *testing.T) {
	f, cfg, w := screenWorker(t)
	cfg.Selection = ragel.RegionSelection{MaxK: 1}
	for _, tc := range []struct {
		line  string
		want  bool
		track ragel.TrackKind
	}{
		{"X-Label: alpha' or 7153=3274--", true, ragel.TrackRaw},
		{`X-Label: alpha" AND  54217 != 315-- -`, true, ragel.TrackRaw},
		{"Cookie: theme=ok; c=label%27%20oR%2015%3D15--", true, ragel.TrackDecoded},
		{"Cookie: c=label') AND 15<45#; theme=ok", true, ragel.TrackRaw},
		{"X-Label: 12 Or 7153=3274--", false, 0},
		{"X-Label: alpha' or 7153=3274", false, 0},
		{"X-Label: alpha' or 7153=3274--bird", false, 0},
		{"X-Label: alpha' or 7153 3274--", false, 0},
		{"X-Label: alpha' or 71 53=3274--", false, 0},
		{"X-Label: alpha' or 7153=32 74--", false, 0},
		{"X-Label: alpha' or 7153==3274--", false, 0},
		{"X-Label: alpha' or 7153=--", false, 0},
		{"X-Label: alpha' or " + strings.Repeat("2", 21) + "=3274--", false, 0},
		{`X-Label: alpha\' or 7153=3274--`, false, 0},
		{"X-Label: SELECT a FROM products WHERE type='ok' AND 7153=3274--", false, 0},
		{"X-Label: -- code example ' or 7153=3274--", false, 0},
		{"X-Label: ```' or 7153=3274--", false, 0},
		{"Cookie: c=label' or 7153; d=3274--", false, 0},
		{"X-Label: alpha' or 7153\r\nX-Other: =3274--", false, 0},
		{"X-Label: not a comparison", false, 0},
	} {
		raw := []byte("GET / HTTP/1.1\r\n" + tc.line + "\r\n\r\n")
		r, err := f.ScreenInto(raw, cfg, nil, w)
		if err != nil || (r.Evidence.Kind == secvec.HTTPBehaviorSQL) != tc.want || tc.want && (!r.Alert || r.Review || r.Evidence.Track != tc.track) {
			t.Errorf("%q evidence=%+v alert=%v review=%v err=%v", tc.line, r.Evidence, r.Alert, r.Review, err)
		}
	}
}
