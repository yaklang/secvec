//go:build minirehs_regions

package secvec_tests

import (
	"os"
	"testing"

	"github.com/yaklang/secvec"
)

func httpForestAsset(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("../assets/http_" + name + ".svhf")
	if err != nil {
		t.Fatal(err)
	}
	switch name {
	case "multi":
		_, err = secvec.DecodeHTTPMultiModel(b)
	case "value":
		_, err = secvec.DecodeHTTPValueModel(b)
	case "rank":
		_, err = secvec.DecodeHTTPRegionRanker(b)
	default:
		t.Fatal("unknown model fixture")
	}
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestHTTPModelInputOwnership(t *testing.T) {
	request, cfg := multiDefaults(t)
	value, err := secvec.DefaultHTTPValueModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, read := range []func() secvec.HTTPModelInputs{request.Inputs, cfg.Ranker.Inputs, value.Inputs} {
		x := read()
		if x.Width == 0 || len(x.Used) == 0 {
			t.Fatal("empty schema")
		}
		for i, f := range x.Used {
			if f < 0 || f >= x.Width || i > 0 && x.Used[i-1] >= f {
				t.Fatal(i, f)
			}
		}
		first := x.Used[0]
		x.Used[0] = -1
		if read().Used[0] != first {
			t.Fatal("borrowed feature map")
		}
	}
}
