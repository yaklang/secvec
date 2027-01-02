package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestCallbackDomainBoundary(t *testing.T) {
	for _, inputCase := range actionInputs(t) {
		for _, tc := range []struct {
			text string
			want bool
		}{
			{"coast.example", false},
			{"https://shop.example/q?name=on_toast.notice", false},
			{"https://east-CoaST.example/", false},
			{"http://post-oast.example", false},
			{"http://post_oast.example", false},
			{"https://abc.oast.example/", true},
			{"oast.example", true},
			{"https://abc.OAST.example/report", true},
			{"value=abc.oast.example", true},
			{"https://c.oastify.com", true},
			{"https://t%6fast.example/", false},
			{"abc%2eoast.example", true},
		} {
			inputCase.read(t, []byte(tc.text), func(a ragel.FlowActions) {
				chain := namedHits(t, a, ragel.TrackRaw, "ssrf_internal") > 0 || a.Statistics().HasDecoded && namedHits(t, a, ragel.TrackDecoded, "ssrf_internal") > 0
				v := secvec.EmbedPayload2xString(tc.text)
				if anyNamedFlag(t, a, "oast_canary_host") != tc.want || anyNamedFlag(t, a, "high_risk_ssrf") != tc.want || chain != tc.want || (v[secvec.Dim2xSubURLAuthorityRisk] > 0) != tc.want {
					t.Errorf("input %q callback=%v high=%v chain=%v authority=%v", tc.text, anyNamedFlag(t, a, "oast_canary_host"), anyNamedFlag(t, a, "high_risk_ssrf"), chain, v[secvec.Dim2xSubURLAuthorityRisk])
				}
			})
		}
	}
}

func TestPayloadIdentifierAndHostBoundaries(t *testing.T) {
	for _, inputCase := range actionInputs(t) {
		for _, tc := range []struct {
			input            string
			callback, global bool
		}{
			{"x.OaStIfY.com%2fpath", true, false},
			{"x.oastify.com.%252526x", true, false},
			{"x.oastify.com%25252eexample", false, false},
			{"x.oastify.com%2541", false, false},
			{"x.oastify.com%25", false, false},
			{"x.oastify.com%2", false, false},
			{"x.oastify.com%zz", false, false},
			{"oastify.com%23", false, false},
			{"x.oastify.com", true, false},
			{"x.oastify.company", false, false},
			{"recycler joiners my_lipsum cycler2", false, false},
			{"{{ cycler.next }}", false, true},
			{"Joiner", false, true},
			{"(lipsum)", false, true},
		} {
			inputCase.read(t, []byte(tc.input), func(a ragel.FlowActions) {
				callback := namedFlag(t, a, ragel.TrackRaw, "callback_endpoint")
				global := namedHits(t, a, ragel.TrackRaw, "ssti_reflect") > 0
				if callback != tc.callback || global != tc.global {
					t.Errorf("%q callback=%v template=%v c99=%v", tc.input, callback, global, inputCase.closed.HasC99Kernel())
				}
			})
		}
	}
}
