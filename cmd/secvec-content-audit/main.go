//go:build minirehs_regions && secvec_training

// Command secvec-content-audit captures private feature matrices for
// offline analysis. Input is the same framed stream used by secvec-replay.
// Files contain embeddings, not raw text. Treat them as private data too.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/offline"
)

var widths = map[string]int{
	"index": 0, "field": 136, "selected": 120, "value": 160, "multi": 248, "review": 192, "payload": 136,
	"content": len(secvec.ContentVector{}), "normalized": len(secvec.NormalizedContentVector{}), "position": secvec.AuditPositionDim,
}

type matrix struct {
	Width int    `json:"width"`
	Rows  int64  `json:"rows"`
	SHA   string `json:"sha256"`
	file  *os.File
	buf   *bufio.Writer
	h     hash.Hash
}

type manifest struct {
	Version  int                `json:"version"`
	Mode     string             `json:"mode"`
	Revision string             `json:"revision"`
	Input    string             `json:"input_sha256"`
	Stages   map[string]*matrix `json:"stages"`
}

// Little-endian rows. Only index carries document labels. Sequence is the
// join key since IDs may repeat when combining different data sources.
func (m *matrix) append(seq, id uint32, label byte, a secvec.HTTPFeatureObservation) error {
	if len(a.Vector) != m.Width {
		return fmt.Errorf("%s width %d, want %d", a.Stage, len(a.Vector), m.Width)
	}
	n := 24 + m.Width*4
	if m.buf.Available() < n {
		if err := m.buf.Flush(); err != nil {
			return err
		}
	}
	b := m.buf.AvailableBuffer()[:n]
	le := binary.LittleEndian
	le.PutUint32(b, seq)
	le.PutUint32(b[4:], id)
	le.PutUint32(b[8:], uint32(a.Field))
	le.PutUint32(b[12:], uint32(a.Bytes))
	b[16], b[17], b[18], b[19] = a.Location, a.Container, label, 0
	le.PutUint32(b[20:], a.Flags)
	for j, x := range a.Vector {
		u := math.Float32bits(x)
		if u&0x7f800000 == 0x7f800000 {
			return errors.New("nonfinite feature")
		}
		le.PutUint32(b[24+j*4:], u)
	}
	m.Rows++
	_, err := m.buf.Write(b)
	return err
}

func export(input io.Reader, dir, mode, stages string) error {
	if dir == "" || mode != "http" && mode != "payload" {
		return errors.New("need -out and valid -mode")
	}
	if stages == "" {
		stages = "field,selected,multi,value,review"
		if mode == "payload" {
			stages = "payload,content"
		}
	}
	meta := manifest{Version: 1, Mode: mode, Stages: map[string]*matrix{"index": {}}}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" {
				meta.Revision = s.Value
			}
			if s.Key == "vcs.modified" && s.Value == "true" {
				meta.Revision += "-modified"
			}
		}
	}
	for _, name := range strings.Split(stages, ",") {
		shared := name == "content" || name == "normalized" || name == "position"
		if widths[name] == 0 || !shared && (mode == "payload") != (name == "payload") || meta.Stages[name] != nil {
			return fmt.Errorf("unexpected stage %q", name)
		}
		meta.Stages[name] = &matrix{Width: widths[name]}
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	defer func() {
		for _, m := range meta.Stages {
			if m.file != nil {
				_ = m.file.Close()
			}
		}
	}()
	for name, m := range meta.Stages {
		f, err := os.OpenFile(filepath.Join(dir, name+".bin"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		m.file = f
		m.h = sha256.New()
		m.buf = bufio.NewWriterSize(io.MultiWriter(f, m.h), 1<<18)
	}
	h := sha256.New()
	r := bufio.NewReaderSize(io.TeeReader(input, h), 1<<18)
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	var d *secvec.HTTPDetector
	var cfg secvec.HTTPMultiConfig
	var err error
	if mode == "http" {
		d, err = secvec.DefaultHTTPDetector()
		if err != nil {
			return err
		}
		cfg, err = secvec.DefaultHTTPScreenConfig()
		if err != nil {
			return err
		}
	}
	var f offline.Frame
	var seq uint32
	var flags uint32
	emit := func(a secvec.HTTPFeatureObservation) error {
		if a.Stage == "multi" {
			flags = a.Flags
		}
		if m := meta.Stages[a.Stage]; m != nil {
			return m.append(seq, f.ID, 255, a)
		}
		return nil
	}
	for ; ; seq++ {
		f, err = offline.ReadFrame(r, 128<<20, f.Raw)
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if seq == math.MaxUint32 {
			return errors.New("too many records")
		}
		flags = 0
		switch {
		case mode == "http" && meta.Stages["position"] != nil:
			_, err = d.WalkHTTPRelations(f.Raw, cfg, &w, emit)
		case mode == "http" && meta.Stages["normalized"] != nil:
			_, err = d.WalkHTTPFeatureViews(f.Raw, cfg, &w, emit)
		case mode == "http":
			_, err = d.WalkHTTPFeatures(f.Raw, cfg, &w, emit)
		case meta.Stages["position"] != nil:
			err = secvec.WalkPayloadRelations(f.Raw, emit)
		case meta.Stages["normalized"] != nil:
			err = secvec.WalkPayloadFeatureViews(f.Raw, emit)
		default:
			err = secvec.WalkPayloadFeatures(f.Raw, emit)
		}
		if err != nil {
			return fmt.Errorf("frame %d: %w", seq, err)
		}
		err = meta.Stages["index"].append(seq, f.ID, f.Label, secvec.HTTPFeatureObservation{Stage: "index", Field: -1, Bytes: len(f.Raw), Flags: flags})
		if err != nil {
			return err
		}
	}
	meta.Input = hex.EncodeToString(h.Sum(nil))
	for _, m := range meta.Stages {
		if err := m.buf.Flush(); err != nil {
			return err
		}
		if err := m.file.Close(); err != nil {
			return err
		}
		m.file = nil
		m.SHA = hex.EncodeToString(m.h.Sum(nil))
	}
	b, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	// Consumers require a valid manifest with matching file hashes.
	return os.WriteFile(filepath.Join(dir, "manifest.json"), append(b, '\n'), 0600)
}

func main() {
	dir := flag.String("out", "", "new private directory")
	mode := flag.String("mode", "http", "http or payload")
	stages := flag.String("stages", "", "field,selected,multi,value,review or payload. Both modes accept content, normalized and position (sparse observations)")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := export(os.Stdin, *dir, *mode, *stages); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
