//go:build minirehs_regions

// Command secvec-http-value extracts one explicitly labelled field per row.
// The JSONL schema matches secvec-http-param. Split related routes, sites,
// decoded values and variants before extraction. Output is split, label,
// two zero bytes, then 160 little-endian float32 coordinates.
package main

import (
	"bufio"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"slices"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

type example struct {
	Request            []byte
	Name, Label, Split string
	Location           secvec.ParamLocation
	Occurrence         *int
}

func extract(in io.Reader, out io.Writer) error {
	cfg, err := secvec.DefaultHTTPMultiConfig()
	if err != nil {
		return err
	}
	model, err := secvec.DefaultHTTPMultiModel()
	if err != nil {
		return err
	}
	cfg.Selection = ragel.RegionSelection{}
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	splits := map[string]byte{"train": 0, "calibration": 1, "validation": 2}
	labels := map[string]byte{"benign": 0, "attack": 1}
	seen := make(map[[32]byte]byte)
	rd := bufio.NewScanner(in)
	rd.Buffer(nil, 2<<20)
	var matches []int
	var row [4 + 4*len(secvec.HTTPValueVector{})]byte
	for n := 1; rd.Scan(); n++ {
		var ex example
		if err := json.Unmarshal(rd.Bytes(), &ex); err != nil {
			return fmt.Errorf("row %d: %w", n, err)
		}
		split, ok := splits[ex.Split]
		label, valid := labels[ex.Label]
		if !ok || !valid {
			return fmt.Errorf("row %d: bad split or label", n)
		}
		id := sha256.Sum256(ex.Request)
		if prev, ok := seen[id]; ok && prev != split {
			return fmt.Errorf("row %d: cross-split request", n)
		}
		seen[id] = split
		r, err := model.InspectValuesInto(ex.Request, cfg, nil, &w)
		if err != nil {
			return fmt.Errorf("row %d: %w", n, err)
		}
		if r.Incomplete {
			return fmt.Errorf("row %d: incomplete request", n)
		}
		// Results are ranked. Occurrences refer to the original wire order.
		matches = matches[:0]
		for i := range r.Regions.Fields {
			f := &r.Regions.Fields[i]
			if f.Location == ex.Location && f.Name == ex.Name {
				matches = append(matches, i)
			}
		}
		want := 0
		if ex.Occurrence != nil {
			want = *ex.Occurrence
		} else if len(matches) > 1 {
			return fmt.Errorf("row %d: ambiguous field", n)
		}
		if want < 0 || want >= len(matches) {
			return fmt.Errorf("row %d: missing field", n)
		}
		slices.SortFunc(matches, func(i, j int) int {
			return cmp.Compare(r.Regions.Fields[i].Index, r.Regions.Fields[j].Index)
		})
		idx := matches[want]
		row[0], row[1] = split, label
		for i, x := range r.Values[idx] {
			binary.LittleEndian.PutUint32(row[4+4*i:], math.Float32bits(x))
		}
		if _, err := out.Write(row[:]); err != nil {
			return err
		}
	}
	return rd.Err()
}

func main() {
	wr := bufio.NewWriterSize(os.Stdout, 1<<20)
	err := extract(os.Stdin, wr)
	if err == nil {
		err = wr.Flush()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
