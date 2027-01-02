//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"sort"
	"strings"
	"testing"
)

func TestCoverageInventory(t *testing.T) {
	ledger := coverageLedger(t)
	owners := coverageReferences(t)
	rows := coverageRows(t, "cases", coverageCaseHeader)
	if len(rows) != len(ledger) {
		t.Fatalf("%d coverage rows, want %d", len(rows), len(ledger))
	}
	anchors := map[string]bool{}
	for _, m := range migrations {
		for _, old := range strings.Fields(m.historical) {
			anchors["Test"+old] = false
		}
	}
	used := map[string]bool{}
	byEntry := map[string][4]int{}
	byOrigin := map[string]int{}
	byBasis := map[string]int{}
	var totals [4]int
	for i, r := range rows {
		key := coverageCaseKey{r[0], r[1]}
		if key != ledger[i] {
			t.Fatalf("out-of-order or missing historical key at row %d: got %v want %v", i+2, key, ledger[i])
		}
		entry, capability, state, refs, gap := r[2], r[3], r[4], r[5], r[6]
		if entry == "-" || capability == "-" || len(gap) < 12 {
			t.Fatalf("incomplete disposition for %v", key)
		}
		idx := -1
		switch state {
		case "partial":
			idx = 0
		case "related":
			idx = 1
		case "pending":
			idx = 2
		case "excluded":
			idx = 3
		default:
			t.Fatalf("unknown disposition %s for %v", state, key)
		}
		if (idx < 2) != (refs != "-") {
			t.Fatalf("references conflict with %s for %v", state, key)
		}
		basis := "index"
		if refs != "-" {
			basis = "contract"
			origin := ""
			local := map[string]bool{}
			for _, id := range strings.Split(refs, ",") {
				owner := owners[id]
				if local[id] || owner == "" {
					t.Fatalf("bad or repeated reference %s for %v", id, key)
				}
				local[id], used[id] = true, true
				if origin == "" {
					origin = owner
				} else if origin != owner {
					origin = "both"
				}
			}
			byOrigin[state+"/"+origin]++
			if _, ok := anchors[key.test]; ok {
				anchors[key.test] = true
				basis = "prior-anchor"
			}
			if local["business"] || local["neighbor"] {
				if !local["business"] || !local["neighbor"] || basis != "prior-anchor" {
					t.Errorf("unpaired patch reference %v", key)
				}
				basis = "local-patch"
			}
		}
		if basis != r[7] {
			t.Errorf("incorrect mapping basis for %v: got %s, want %s", key, r[7], basis)
		}
		byBasis[basis]++
		counts := byEntry[entry]
		counts[idx]++
		byEntry[entry] = counts
		totals[idx]++
	}
	for a, ok := range anchors {
		if !ok {
			t.Errorf("original migration anchor %s has no linked condition", a)
		}
	}
	for id := range owners {
		if !used[id] {
			t.Errorf("orphaned assertion %s", id)
		}
	}
	var entries []string
	for e := range byEntry {
		entries = append(entries, e)
	}
	sort.Strings(entries)
	t.Logf("%d source-qualified cases, %d original anchors, %d distinct assertion sites. Partial / related / pending / excluded = %v; references by owner %v", len(ledger), len(anchors), len(owners), totals, byOrigin)
	t.Logf("reference basis %v", byBasis)
	for _, e := range entries {
		t.Logf("%s %v", e, byEntry[e])
	}
}
