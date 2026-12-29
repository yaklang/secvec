//go:build minirehs_regions

package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"slices"
	"sort"
	"testing"

	sv "github.com/yaklang/secvec"
)

// Exercise the same merged tables as TestFrozenPayloadProjection and
// TestFrozenHTTPProjection, including positions not yet exposed by Has.
// Check original and added coordinates independently of projector output.
func TestRawStageReferences(t *testing.T) {
	rows := make(map[string]sv.PVec2x)
	var keys []string
	add := func(id string, v sv.PVec2x, corrections map[int]float32) {
		if _, ok := rows[id]; ok {
			t.Fatalf("duplicate spelling %s", id)
		}
		for i, x := range corrections {
			v[i] = x
		}
		rows[id] = v
		keys = append(keys, id)
	}
	for _, tc := range payloads(t) {
		add("p/"+tc.name, tc.want, beforePolicy[tc.name])
	}
	for _, tc := range flows {
		for _, j := range comparableSlots[tc.name] {
			label := fmt.Sprintf("%s/%d", tc.name, j)
			s := spellings[slotRef{tc.name, j}]
			add("h/"+label, tc.fields[j].slot, s.raw)
			if s.width > 0 {
				add("d/"+label, s.derived, s.decoded)
			}
		}
	}
	if len(keys) != 95 {
		t.Fatalf("got %d legacy spellings, want 95", len(keys))
	}
	prefix, all := stageDigests(keys, rows)
	if prefix != frozenPrefixDigest {
		t.Error("legacy statistics or signed spectrum changed")
	}
	if all != frozenRawDigest {
		t.Error("raw spelling morphology changed")
	}

	// Freeze the independently measured residual slots too. Including the
	// six alternate spellings guards single-step transforms and pairs even
	// while the HTTP API cannot yet emit all of the corresponding facts.
	keys = nil
	rows = make(map[string]sv.PVec2x)
	rawCount := 0
	for _, tc := range flows {
		for j, field := range tc.fields {
			if slices.Contains(comparableSlots[tc.name], j) {
				continue
			}
			ref := slotRef{tc.name, j}
			label := fmt.Sprintf("%s/%d", tc.name, j)
			add("h/"+label, field.slot, remainingRaw[ref])
			rawCount++
			switch {
			case tc.name == "layers" || tc.name == "separators" && j >= 7:
				var patch map[int]float32
				if origins[tc.name][j].layers == 2 {
					patch = onceDecoded
				}
				add("form/"+label, field.slot, patch)
			case tc.name == "mixed" && j == 2:
				q := spellings[slotRef{"mixed", 0}]
				add("json/"+label, q.derived, q.decoded)
			}
		}
	}
	_, remaining := stageDigests(keys, rows)
	if rawCount != 32 || len(keys) != 38 || remaining != frozenBoundaryDigest {
		t.Fatalf("residual morphology changed: %d slots, %d spellings", rawCount, len(keys))
	}
}

func stageDigests(keys []string, rows map[string]sv.PVec2x) (string, string) {
	sort.Strings(keys)
	prefix, all := sha256.New(), sha256.New()
	for _, id := range keys {
		fmt.Fprintf(prefix, "%s\x00", id)
		fmt.Fprintf(all, "%s\x00", id)
		for i, x := range rows[id] {
			if i >= 24 && i < 40 || i >= 60 {
				continue
			}
			var bits [4]byte
			binary.LittleEndian.PutUint32(bits[:], math.Float32bits(x))
			all.Write(bits[:])
			if i >= 8 && i < 16 || i == 18 || i == 19 || i >= 40 {
				prefix.Write(bits[:])
			}
		}
	}
	return fmt.Sprintf("%x", prefix.Sum(nil)), fmt.Sprintf("%x", all.Sum(nil))
}
