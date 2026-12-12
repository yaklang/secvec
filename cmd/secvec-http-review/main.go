//go:build minirehs_regions

// Command secvec-http-review streams labelled JSONL requests through the
// first-stage screen. Input has base64 request, label (benign or attack)
// and split (train, calibration or validation). Partition related requests
// before extraction. One record per eligible cue, grouped by request.
// Record layout: split, label, permissions, reserved byte, little-endian
// request ordinal (uint32) and 192 little-endian float32 coordinates.
package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"

	"github.com/yaklang/secvec"
)

func extract(in io.Reader, out io.Writer) error {
	f, err := secvec.DefaultHTTPFilter()
	if err != nil {
		return err
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		return err
	}
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	splits := map[string]byte{"train": 0, "calibration": 1, "validation": 2}
	labels := map[string]byte{"benign": 0, "attack": 1}
	r := bufio.NewScanner(in)
	r.Buffer(nil, 8<<20)
	var row [8 + 4*len(secvec.HTTPReviewVector{})]byte
	for i := uint32(1); r.Scan(); i++ {
		var ex struct {
			Request      []byte
			Split, Label string
		}
		if err := json.Unmarshal(r.Bytes(), &ex); err != nil {
			return fmt.Errorf("row %d: invalid JSON or base64", i)
		}
		part, ok := splits[ex.Split]
		y, valid := labels[ex.Label]
		if !ok || !valid || len(ex.Request) == 0 || i == 0 {
			return fmt.Errorf("row %d: invalid request, label or split", i)
		}
		_, fields, err := f.ReviewCandidatesInto(ex.Request, cfg, nil, &w)
		if err != nil {
			return fmt.Errorf("row %d: %w", i, err)
		}
		row[0], row[1] = part, y
		binary.LittleEndian.PutUint32(row[4:], i)
		for j := range fields {
			a := &fields[j]
			row[2] = 0
			if a.MayPass {
				row[2] |= 1
			}
			if a.MayAlert {
				row[2] |= 2
			}
			for k, v := range a.Vector {
				binary.LittleEndian.PutUint32(row[8+4*k:], math.Float32bits(v))
			}
			if _, err := out.Write(row[:]); err != nil {
				return err
			}
		}
	}
	return r.Err()
}

func main() {
	w := bufio.NewWriterSize(os.Stdout, 1<<20)
	err := extract(os.Stdin, w)
	if err == nil {
		err = w.Flush()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
