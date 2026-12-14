//go:build secvec_training && minirehs_regions

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestInterpretationExport(t *testing.T) {
	for _, opts := range []setOptions{{size: 1}, {fieldProfile: true}, {footprint: true}, {script: true}} {
		if err := exportSet("interpretations", "all", 0, false, opts, framed("one"), &bytes.Buffer{}); err == nil {
			t.Fatal("accepted inconsistent schema")
		}
	}
	raw := []string{"color%20blue", "color+blue%2Bgreen", "unfinished%2", "color%20blue", "", strings.Repeat("words on several lines.\n\n", 1400)}
	var out bytes.Buffer
	if err := export("interpretations", "all", 0, false, framed(raw...), &out); err != nil {
		t.Fatal(err)
	}
	if string(out.Next(8)) != "SVSI0001" || binary.Size(interpretationRow{}) != 11480 || out.Len() != 11480*len(raw) {
		t.Fatal("schema drift")
	}
	var first interpretationRow
	for i, s := range raw {
		var row interpretationRow
		readSet(t, &out, &row)
		if row.SHA256 != sha256.Sum256([]byte(s)) || int(row.Bytes) != len(s) {
			t.Fatal("identity", i)
		}
		if i >= 4 {
			if row.Complete != 0 || row.Observed != 0 || row.Retained != 0 || row.Index != ^uint32(0) || row.Count == 1 || row.Views != (interpretationRow{}).Views || row.Lexical != (interpretationRow{}).Lexical {
				t.Fatal("unavailable segment")
			}
			continue
		}
		if row.Retained != 1 || row.Observed != 7 || row.Complete&1 == 0 || row.Views[0].Bytes != row.Bytes || row.Views[0].ErrorAt != -1 {
			t.Fatal("raw view")
		}
		pct := row.Views[ragel.FieldPercent]
		switch i {
		case 0:
			if row.Candidates != 2 || row.Terminal != 2 || row.Complete&2 == 0 || pct.Bytes != 10 || pct.Changes != 1 {
				t.Fatal("percent")
			}
			first = row
		case 1:
			if row.Terminal != 6 || row.Candidates != 6 || row.Complete&6 != 6 || row.Views[ragel.FieldForm].Vector == pct.Vector {
				t.Fatal("ambiguous plus")
			}
		case 2:
			if row.Complete&2 != 0 || pct.ErrorAt != 10 || row.Candidates != 0 {
				t.Fatal("incomplete percent")
			}
		case 3:
			if row != first {
				t.Fatal("label or preceding row changed export")
			}
		}
	}
}
