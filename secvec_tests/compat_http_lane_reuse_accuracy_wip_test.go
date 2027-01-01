//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"fmt"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/featureplan"
	"reflect"
	"strings"
	"testing"
)

func TestSharedDestinationKeepsPeerRanks(t *testing.T) {
	status := new(secvec.HTTPRegionWorkspace).ReuseStatus()
	if featureplan.Eager || status.MemoEnabled || status.SharingEnabled {
		t.Skip("requires sparse lane admission")
	}
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var shared, probe secvec.HTTPRegionWorkspace
	defer shared.Close()
	defer probe.Close()
	if err = probe.SetSelectionProbe(&secvec.HTTPSelectionProbe{
		Selection: ragel.RegionSelection{MaxK: 8}, Visit: func(secvec.HTTPSelectionSample) {},
	}); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{2, 4, 9, 35} {
		for _, role := range []string{"target", "out", "label"} {
			fields := make([]string, n)
			for j := range fields {
				fields[j] = fmt.Sprintf("note%d=daily%%20report", j)
			}
			fields[n-1] = role + "=daily%20report"
			form := strings.Join(fields, "&")
			for _, msg := range []string{
				"GET /?" + form + " HTTP/1.1\r\nHost: example.invalid\r\n\r\n",
				fmt.Sprintf("POST / HTTP/1.1\r\nHost: example.invalid\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s", len(form), form),
			} {
				v := []byte(msg)
				a, q, err := d.ShadowInto(v, cfg, nil, &shared, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete})
				if err != nil {
					t.Fatal(err)
				}
				b, q2, err := d.ShadowInto(v, cfg, nil, &probe, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete})
				if err != nil || !reflect.DeepEqual(a, b) || !reflect.DeepEqual(q, q2) {
					t.Fatalf("independent selection changed a result for %d fields ending in %s: %v", n, role, err)
				}
				want := 2
				if role == "label" {
					want = 0
				}
				if len(a.Regions.Fields) != want {
					t.Fatalf("%d fields ending in %s retained %d, want %d", n, role, len(a.Regions.Fields), want)
				}
			}
		}
	}
}
