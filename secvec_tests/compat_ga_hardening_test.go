package secvec_tests

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"math"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func TestStratifiedSiteCalibrationWeights(t *testing.T) {
	samples := []secvec.Sample{
		func() secvec.Sample {
			s := secvec.NewPayloadSample2x(secvec.ClassBenignNaturalText, "Normal quarterly engineering status update.", false)
			s.GroupKey = "global:1"
			return s
		}(),
		func() secvec.Sample {
			s := secvec.NewPayloadSample2x(secvec.ClassBenignStructured, `{"page":1,"limit":20}`, false)
			s.GroupKey = "global:2"
			return s
		}(),
		func() secvec.Sample {
			s := secvec.NewPayloadSample2x(secvec.ClassSQLi, `' UNION SELECT username, password FROM users--`, false)
			s.GroupKey = "global:3"
			return s
		}(),
		func() secvec.Sample {
			s := secvec.NewPayloadSample2x(secvec.ClassBenignCodeJS, `function renderCard(title) { return title.trim(); }`, true)
			s.GroupKey = "site:acme:1"
			return s
		}(),
		func() secvec.Sample {
			s := secvec.NewPayloadSample2x(secvec.ClassXSS, `<svg onload=alert(document.cookie)>`, false)
			s.GroupKey = "site:acme:2"
			return s
		}(),
	}

	weighted := secvec.BalanceSiteCalibrationWeights(samples, "site:acme:", 0.30)
	var siteSum, globalSum float64
	for _, s := range weighted {
		if strings.HasPrefix(s.GroupKey, "site:acme:") {
			siteSum += float64(s.Weight)
		} else {
			globalSum += float64(s.Weight)
		}
	}
	tot := siteSum + globalSum
	if math.Abs(tot-float64(len(weighted))) > 1e-4 {
		t.Fatalf("total weight = %f, want %d", tot, len(weighted))
	}
	if math.Abs(siteSum/tot-0.30) > 1e-4 {
		t.Fatalf("site weight share = %f, want 0.30", siteSum/tot)
	}

	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatalf("DefaultPayloadModel: %v", err)
	}
	if _, err := m.CalibrateAttackTemperature(weighted); err != nil {
		t.Fatalf("CalibrateAttackTemperature with stratified weights failed: %v", err)
	}
	if _, err := m.CalibrateNeymanPearsonBiases(weighted); err != nil {
		t.Fatalf("CalibrateNeymanPearsonBiases with stratified weights failed: %v", err)
	}

	bad := append([]secvec.Sample(nil), weighted...)
	bad[0].Weight = float32(math.NaN())
	if _, err := m.CalibrateAttackTemperature(bad); err == nil {
		t.Fatalf("expected error on NaN sample weight")
	}
}

func gzipBytesHelper(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func encodeUTF16LEHelper(s string) []byte {
	var out []byte
	for i := 0; i < len(s); i++ {
		out = append(out, s[i], 0x00)
	}
	return out
}

func TestDecodeModelPrototypeRange(t *testing.T) {
	// Finite coordinates can overflow a weighted dot before normalization.
	// Keep accepted models bit-identical, including sparse and padded tiers.
	for _, tc := range []struct {
		name           string
		weight, center float32
		dims, active   int
		reject         bool
	}{
		{"ordinary", 1, 1, 64, 1, false},
		{"large-safe", 1e30, 1, 128, 1, false},
		{"zero-weight", 0, math.MaxFloat32, 64, 1, false},
		{"product-overflow", 1e28, -1e20, 64, 1, true},
		{"sum-overflow", 2e38, 1, 256, 4, true},
		{"normalization-overflow", 0.01, 3e38, 256, 256, true},
		{"small-signed", -0.25, 0.9, 64, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, allow := range []bool{false, true} {
				m := secvec.NewEmptyModelWithDim(secvec.SpacePayload, tc.dims)
				meta := secvec.LookupClassMeta(secvec.ClassBenignNaturalText)
				m.Classes = []secvec.ClassEntry{{Meta: meta}}
				p := secvec.Prototype{UnitCenter: make([]float32, tc.dims), RawMean: make([]float32, tc.dims), Count: 1}
				for i := 0; i < tc.active; i++ {
					// Spread the first coordinates across the independent tiers.
					j := (i%(tc.dims/secvec.DimPVec))*secvec.DimPVec + i/(tc.dims/secvec.DimPVec)
					m.FeatureWeights[j] = tc.weight
					p.UnitCenter[j] = tc.center
				}
				if allow {
					m.Allowlist = []secvec.AllowlistEntry{{ClassName: meta.Name, Prototype: p}}
				} else {
					m.Classes[0].Prototypes = []secvec.Prototype{p}
				}
				binary, err := m.MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}
				js, err := json.Marshal(m)
				if err != nil {
					t.Fatal(err)
				}
				for _, blob := range [][]byte{binary, js} {
					got, err := secvec.DecodeModel(blob)
					if tc.reject {
						if err == nil || got != nil {
							t.Errorf("accepted unsafe prototype (allowlist=%v, json=%v)", allow, blob[0] == '{')
						}
						continue
					}
					if err != nil {
						t.Fatalf("safe model rejected: %v", err)
					}
					var proto *secvec.Prototype
					if allow {
						proto = &got.Allowlist[0].Prototype
					} else {
						proto = &got.Classes[0].Prototypes[0]
					}
					if got.FeatureWeights[0] != tc.weight || proto.UnitCenter[0] != tc.center {
						t.Fatal("decoder changed model parameters")
					}
				}
			}
		})
	}
}
