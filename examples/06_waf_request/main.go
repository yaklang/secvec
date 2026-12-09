// Command waf-request encodes captured HTTP request fields, trains a native
// binary request model, or scores requests locally. It never sends HTTP requests.
package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/yaklang/secvec"
)

const (
	normal  = "WAFNormalRequest"
	anomaly = "WAFAnomalousRequest"
)

type request struct {
	Method      string `json:"method"`
	Target      string `json:"target"`
	ContentType string `json:"content_type"`
	Body        []byte `json:"body_b64"`
}

func requests(in io.Reader, dim int, write func(secvec.PVec4x) error) error {
	dec := json.NewDecoder(bufio.NewReader(in))
	workers := min(runtime.GOMAXPROCS(0), 12)
	for {
		batch := make([]request, 0, 256)
		for len(batch) < cap(batch) {
			var r request
			if err := dec.Decode(&r); err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				return err
			}
			batch = append(batch, r)
		}
		if len(batch) == 0 {
			return nil
		}
		vecs := make([]secvec.PVec4x, len(batch))
		errs := make([]error, len(batch))
		var wg sync.WaitGroup
		for w := 0; w < min(workers, len(batch)); w++ {
			wg.Add(1)
			go func(start int) {
				defer wg.Done()
				for i := start; i < len(batch); i += workers {
					r := &batch[i]
					vecs[i], errs[i] = requestFeatures(r, dim)
				}
			}(w)
		}
		wg.Wait()
		for i, vec := range vecs {
			if errs[i] != nil {
				return errs[i]
			}
			if err := write(vec); err != nil {
				return err
			}
		}
	}
}

// Files exported by train.py use an 8-byte magic, a little-endian dimension,
// then one byte of binary ground truth and dim little-endian float32s per row.
func readSamples(path string) ([]secvec.Sample, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	in := bufio.NewReaderSize(f, 1<<20)
	var header [12]byte
	if _, err := io.ReadFull(in, header[:]); err != nil {
		return nil, 0, err
	}
	dim := int(binary.LittleEndian.Uint32(header[8:]))
	size := 1 + 4*dim
	if string(header[:8]) != "WAFVEC01" || !secvec.ValidInputDim(dim) || (info.Size()-12)%int64(size) != 0 {
		return nil, 0, errors.New("invalid WAF feature file header or size")
	}
	count := int((info.Size() - 12) / int64(size))
	out := make([]secvec.Sample, count)
	// Share one backing array across rows. Train consumes these vectors read-only.
	data := make([]float32, count*dim)
	buf := make([]byte, size)
	for i := range out {
		if _, err := io.ReadFull(in, buf); err != nil {
			return nil, 0, err
		}
		if buf[0] > 1 {
			return nil, 0, fmt.Errorf("invalid label at row %d", i)
		}
		label := normal
		if buf[0] == 1 {
			label = anomaly
		}
		vec := data[i*dim : (i+1)*dim]
		for j := range vec {
			vec[j] = math.Float32frombits(binary.LittleEndian.Uint32(buf[1+4*j:]))
			if math.IsNaN(float64(vec[j])) || math.IsInf(float64(vec[j]), 0) {
				return nil, 0, fmt.Errorf("non-finite coordinate at row %d", i)
			}
		}
		out[i] = secvec.Sample{Label: label, Meta: secvec.ClassMeta{Name: label, Category: "waf_request", IsAttack: buf[0] == 1}, VecSlice: vec}
	}
	return out, dim, nil
}

func fit(args []string) error {
	flags := flag.NewFlagSet("train", flag.ContinueOnError)
	tr := flags.String("train", "", "training feature file")
	cal := flags.String("calibration", "", "independent calibration feature file")
	out := flags.String("out", "", "candidate .svmodel file")
	epochs := flags.Int("epochs", 6, "training epochs")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *tr == "" || *cal == "" || *out == "" || *epochs < 1 {
		return errors.New("train requires -train, -calibration, -out and positive epochs")
	}
	samples, dim, err := readSamples(*tr)
	if err != nil {
		return err
	}
	validation, vd, err := readSamples(*cal)
	if err != nil {
		return err
	}
	if vd != dim {
		return errors.New("calibration dimension differs from training")
	}
	cfg := secvec.DefaultTrainConfig(secvec.SpaceFlow)
	cfg.InputDim = dim
	cfg.UseDeepV3 = true
	cfg.HiddenDim, cfg.Hidden2, cfg.CrossRank, cfg.SubCenters = 32, 16, 4, 1
	cfg.PrototypesPerClass = 4
	cfg.BatchSize, cfg.Epochs, cfg.DistillTeachers = 512, *epochs, 0
	m, err := secvec.Train(samples, cfg)
	if err != nil {
		return err
	}
	m, err = m.CalibrateAttackTemperature(validation)
	if err != nil {
		return err
	}
	if err = m.SaveFile(*out); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "trained %d and calibrated %d requests, dim=%d temperature=%.2f\n", len(samples), len(validation), dim, m.MLPTemp)
	return nil
}

func loadWAF(path string) (*secvec.Model, error) {
	m, err := secvec.LoadModel(path)
	if err != nil {
		return nil, err
	}
	if m.Space != secvec.SpaceFlow || len(m.Classes) != 2 {
		return nil, errors.New("expected binary WAF request model")
	}
	var realNormal, realAnomaly bool
	for _, c := range m.Classes {
		realNormal = realNormal || c.Meta.Name == normal && !c.Meta.IsAttack
		realAnomaly = realAnomaly || c.Meta.Name == anomaly && c.Meta.IsAttack
	}
	if !realNormal || !realAnomaly {
		return nil, errors.New("model does not contain WAF request classes")
	}
	return m, nil
}

func loadRequestModel(path string) (*secvec.WAFRequestModel, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return secvec.DecodeWAFRequestModel(f)
}

// Score each incoming item immediately, including when stdin is a long-lived pipe.
func score(path string, in io.Reader, out io.Writer) error {
	var classify func(request) (any, error)
	if filepath.Ext(path) == ".json" {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var header struct {
			Format string `json:"format"`
		}
		if err := json.Unmarshal(data, &header); err != nil {
			return err
		}
		if header.Format == "secvec-waf-cascade-v1" || header.Format == "secvec-waf-cascade-v2" || header.Format == "secvec-waf-cascade-v3" {
			m, err := secvec.DecodeWAFCascade(bytes.NewReader(data))
			if err != nil {
				return err
			}
			classify = func(r request) (any, error) { return m.PredictRequest(r.Method, r.Target, r.ContentType, r.Body) }
		} else {
			m, err := secvec.DecodeWAFRequestModel(bytes.NewReader(data))
			if err != nil {
				return err
			}
			classify = func(r request) (any, error) { return m.PredictRequest(r.Method, r.Target, r.ContentType, r.Body) }
		}

	} else {
		m, err := loadWAF(path)
		if err != nil {
			return err
		}
		classify = func(r request) (any, error) {
			v, err := requestFeatures(&r, m.InputDim)
			if err != nil {
				return nil, err
			}
			p := m.PredictFastSlice(v[:m.InputDim])
			return struct {
				AttackProbability float32 `json:"attack_probability"`
				ModelLabel        string  `json:"model_label"`
			}{p.AttackProb, p.Label}, nil
		}
	}
	dec := json.NewDecoder(bufio.NewReader(in))
	enc := json.NewEncoder(out)
	for {
		var r request
		if err := dec.Decode(&r); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		v, err := classify(r)
		if err != nil {
			return err
		}
		if err := enc.Encode(v); err != nil {
			return err
		}
	}
}

func requestFeatures(r *request, dim int) (secvec.PVec4x, error) {
	if dim == secvec.DimWAFContent {
		v, err := secvec.EmbedWAFContent(r.Method, r.Target, r.ContentType, r.Body)
		var result secvec.PVec4x
		copy(result[:], v[:])
		return result, err
	}
	if dim == secvec.DimFastWAFRequest {
		v, err := secvec.EmbedFastWAFRequest(r.Method, r.Target, r.ContentType, r.Body)
		var result secvec.PVec4x
		copy(result[:], v[:])
		return result, err
	}
	if dim == secvec.DimPVec4x {
		return secvec.EmbedWAFRequest4x(r.Method, r.Target, r.ContentType, r.Body)
	}
	v, err := secvec.EmbedWAFRequest2x(r.Method, r.Target, r.ContentType, r.Body)
	var result secvec.PVec4x
	copy(result[:], v[:])
	return result, err
}

func encodeTextTerms(in io.Reader, out io.Writer, fieldStats bool) error {
	dec := json.NewDecoder(bufio.NewReader(in))
	var ids []uint16
	var packed []byte
	for {
		var r request
		if err := dec.Decode(&r); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if fieldStats {
			v, err := secvec.EmbedWAFFieldStats(r.Method, r.Target, r.ContentType, r.Body)
			if err != nil {
				return err
			}
			packed = packed[:0]
			for _, x := range v {
				packed = binary.LittleEndian.AppendUint32(packed, math.Float32bits(x))
			}
			if _, err = out.Write(packed); err != nil {
				return err
			}
			continue
		}
		var err error
		ids, err = secvec.AppendWAFTextTerms(ids[:0], r.Method, r.Target, r.ContentType, r.Body)
		if err != nil {
			return err
		}
		packed = binary.LittleEndian.AppendUint16(packed[:0], uint16(len(ids)))
		for _, id := range ids {
			packed = binary.LittleEndian.AppendUint16(packed, id)
		}
		if _, err = out.Write(packed); err != nil {
			return err
		}
	}
}

func run() error {
	if len(os.Args) < 2 {
		return errors.New("choose encode, encode-content, dimensions, content-dimensions, train, evaluate, score, or bench")
	}
	out := bufio.NewWriterSize(os.Stdout, 1<<20)
	var err error
	switch os.Args[1] {
	case "bench":
		return benchmark(os.Args[2:])
	case "encode-text-terms", "encode-field-stats":
		err = encodeTextTerms(os.Stdin, out, os.Args[1] == "encode-field-stats")
	case "content-dimensions":
		return json.NewEncoder(os.Stdout).Encode(secvec.WAFContentDimensions())
	case "dimensions":
		return json.NewEncoder(os.Stdout).Encode(secvec.AllDimSpecs())
	case "encode", "encode-content":
		dim := secvec.DimPVec4x
		if os.Args[1] == "encode-content" {
			dim = secvec.DimWAFContent
		}
		var encoded [secvec.DimPVec4x * 4]byte
		err = requests(os.Stdin, dim, func(v secvec.PVec4x) error {
			for i, x := range v[:dim] {
				binary.LittleEndian.PutUint32(encoded[4*i:], math.Float32bits(x))
			}
			_, e := out.Write(encoded[:dim*4])
			return e
		})
	case "train":
		return fit(os.Args[2:])
	case "score":
		f := flag.NewFlagSet("score", flag.ContinueOnError)
		path := f.String("model", "", "calibrated request .json or binary request .svmodel file")
		if err := f.Parse(os.Args[2:]); err != nil {
			return err
		}
		return score(*path, os.Stdin, os.Stdout)
	case "evaluate":
		f := flag.NewFlagSet(os.Args[1], flag.ContinueOnError)
		path := f.String("model", "", "binary request .svmodel file")
		input := f.String("input", "", "labeled feature file for evaluation")
		if err = f.Parse(os.Args[2:]); err != nil {
			return err
		}
		m, e := loadWAF(*path)
		if e != nil {
			return e
		}
		rows, dim, e := readSamples(*input)
		if e != nil {
			return e
		}
		if dim != m.InputDim {
			return errors.New("feature dimension differs from model")
		}
		var result [5]byte
		for _, s := range rows {
			p := m.PredictFastSlice(s.VecSlice)
			binary.LittleEndian.PutUint32(result[:4], math.Float32bits(p.AttackProb))
			result[4] = 0
			if p.IsAttack {
				result[4] = 1
			}
			if _, e = out.Write(result[:]); e != nil {
				return e
			}
		}
	default:
		return fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		return err
	}
	return out.Flush()
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
