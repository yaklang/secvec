//go:build minirehs_regions

// Command secvec-http-multi extracts one fixed-width multi-vector readout
// per labelled request. It does not assign request labels to individual fields.
// Input JSONL uses base64 request, split and label. Output is little-endian
// [split:u8,label:u8,reserved:u16,248 x float32] in input order.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"os"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

type example struct {
	Split   string `json:"split"`
	Request []byte `json:"request"`
	Label   string `json:"label"`
}

func extract(in io.Reader, out io.Writer, cfg secvec.HTTPMultiConfig) error {
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	r := bufio.NewScanner(in)
	r.Buffer(nil, 2<<20)
	var row [4 + 4*len(secvec.HTTPMultiVector{})]byte
	splits := map[string]byte{"train": 0, "calibration": 1, "validation": 2}
	labels := map[string]byte{"benign": 0, "attack": 1}
	seen := make(map[[32]byte]byte)
	for i := 1; r.Scan(); i++ {
		var x example
		if err := json.Unmarshal(r.Bytes(), &x); err != nil {
			return fmt.Errorf("row %d: %w", i, err)
		}
		split, ok := splits[x.Split]
		label, valid := labels[x.Label]
		if !ok || !valid {
			return fmt.Errorf("row %d: invalid label or split", i)
		}
		id := sha256.Sum256(x.Request)
		if prev, ok := seen[id]; ok && prev != split {
			return fmt.Errorf("row %d: request overlaps splits", i)
		}
		seen[id] = split
		rep, err := secvec.EmbedHTTPMultiInto(x.Request, cfg, &w)
		if err != nil {
			return fmt.Errorf("row %d: %w", i, err)
		}
		if rep.Regions.Stats.OmittedFields != 0 {
			return fmt.Errorf("row %d: request exceeds input budget", i)
		}
		row[0], row[1] = split, label
		for j, v := range rep.Vector {
			binary.LittleEndian.PutUint32(row[4+j*4:], math.Float32bits(v))
		}
		if _, err = out.Write(row[:]); err != nil {
			return err
		}
	}
	return r.Err()
}

func main() {
	heuristic := flag.Bool("heuristic", false, "use the original evidence ordering")
	one := flag.Bool("top1", false, "retain one field")
	flag.Parse()
	cfg, err := secvec.DefaultHTTPMultiConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *heuristic {
		cfg.Ranker = nil
	}
	if *one {
		cfg.Selection = ragel.RegionSelection{MaxK: 1}
	}
	w := bufio.NewWriterSize(os.Stdout, 1<<20)
	err = extract(os.Stdin, w, cfg)
	if err == nil {
		err = w.Flush()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
