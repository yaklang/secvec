//go:build minirehs_regions && secvec_training && !secvec_value_cache && !secvec_repeat_values

package secvec_tests

import (
	"errors"
	"reflect"
	"testing"

	"github.com/yaklang/secvec"
)

// An audit is a subscription to the production decision. It cannot
// change field admission, turn a sparse field into a full projection,
// lose an input, or retain an aborted callback across requests.
func TestHTTPAuditSparseDelivery(t *testing.T) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("GET /topics?count=42&name=docs&count=17 HTTP/1.1\r\nHost: demo.invalid\r\nCookie: lang=en; theme=blue\r\n\r\n")
	var serving, audit secvec.HTTPRegionWorkspace
	defer serving.Close()
	defer audit.Close()
	stop := errors.New("subscriber stopped")
	_, err = d.WalkHTTPRelations(raw, cfg, &audit, func(row secvec.HTTPFeatureObservation) error {
		if row.Flags&secvec.AuditSparse != 0 {
			return stop
		}
		return nil
	})
	if !errors.Is(err, stop) || audit.FeatureAuditActive() {
		t.Fatalf("sparse stop %v, active %t", err, audit.FeatureAuditActive())
	}
	for _, dense := range []bool{false, true, false} {
		cfg.DisableSparseActive = dense
		want, err := d.DetectInto(raw, cfg, nil, &serving)
		if err != nil {
			t.Fatal(err)
		}
		sparse := map[int]bool{}
		seen := map[int]bool{}
		bytes, numeric := 0, 0
		got, err := d.WalkHTTPRelations(raw, cfg, &audit, func(row secvec.HTTPFeatureObservation) error {
			if row.Stage != "field" {
				if sparse[row.Field] {
					t.Fatalf("sparse field %d produced %s", row.Field, row.Stage)
				}
				return nil
			}
			if seen[row.Field] || len(row.Vector) != 136 {
				t.Fatalf("invalid field %d width %d", row.Field, len(row.Vector))
			}
			seen[row.Field] = true
			if row.Flags&secvec.AuditSparse == 0 {
				return nil
			}
			if dense || row.Flags&secvec.AuditFast == 0 {
				t.Fatalf("misclassified sparse field %d", row.Field)
			}
			sparse[row.Field] = true
			bytes += row.Bytes
			for k, v := range row.Vector {
				if k >= 6 && k != secvec.DimPayloadLenLog && k != secvec.DimShannonEntropy && v != 0 {
					t.Fatalf("unexpected coordinate %d", k)
				}
			}
			if row.Vector[secvec.DimNumericPurity] == 1 {
				numeric++
				if row.Bytes != 2 || row.Vector[secvec.DimPayloadLenLog] <= 0 || row.Vector[secvec.DimShannonEntropy] <= 0 {
					t.Fatal("incomplete scalar summary")
				}
			}
			return nil
		})
		if err != nil || !reflect.DeepEqual(got, want) || audit.FeatureAuditActive() {
			t.Fatalf("serving parity dense=%t, err=%v", dense, err)
		}
		if len(seen) != want.Regions.Stats.InputFields || len(sparse) != serving.ZeroSignalSkippedFields() || bytes != serving.ZeroSignalSkippedBytes() || !dense && numeric != 2 {
			t.Fatalf("dense=%t fields=%d/%d sparse=%d/%d bytes=%d/%d numeric=%d", dense, len(seen), want.Regions.Stats.InputFields, len(sparse), serving.ZeroSignalSkippedFields(), bytes, serving.ZeroSignalSkippedBytes(), numeric)
		}
	}
}
