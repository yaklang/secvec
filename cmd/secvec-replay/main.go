//go:build minirehs_regions

// Command secvec-replay emits deterministic per-record JSON for offline
// comparison. It accepts binary frames only. No request is transmitted.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/cmd/internal/benchflag"
	"github.com/yaklang/secvec/internal/offline"
)

type options struct {
	result                     bool
	capture                    string
	payloadRank                string
	viewRank                   string
	semanticRank               string
	fieldRank                  string
	jointRank                  string
	httpSemantic               string
	shadow                     string
	probeOrder                 string
	probeK                     int
	structure                  string
	limits                     offline.StructureLimits
	mode, format, profile      string
	names, all, digest, closed bool
	spans, sourceMap           bool
	origins                    bool
	maxBytes                   int64
	dim                        int
	budget                     secvec.HTTPByteBudget
	framing                    secvec.HTTPFramingOptions
	cfg                        secvec.HTTPMultiConfig
}

func parse(args []string, diag io.Writer) (options, error) {
	c, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		return options{}, err
	}
	o := options{cfg: c}
	flags := flag.NewFlagSet("secvec-replay", flag.ContinueOnError)
	flags.SetOutput(diag)
	flags.StringVar(&o.mode, "mode", "http", "http or payload")
	flags.BoolVar(&o.result, "result", false, "emit unified detection results without a decision policy")
	flags.StringVar(&o.capture, "capture", "", "trusted HTTP capture state for -result (unknown, partial or complete, default unknown)")
	flags.StringVar(&o.payloadRank, "payload-rank", "", "local SVPRNK01 forest or SVPRNK02 ensemble for auxiliary payload ranking (fixed syntax options)")
	flags.StringVar(&o.viewRank, "view-rank", "", "local SVVRNK01 ensemble for whole-value ranking (-mode payload -dim 128 -result)")
	flags.StringVar(&o.semanticRank, "semantic-rank", "", "local SVSEMR01 with 128d payload -result or as the teacher for -http-semantic-rank")
	flags.StringVar(&o.fieldRank, "field-rank", "", "local SVFRNK01 ensemble for auxiliary HTTP value ranking (fixed syntax options)")
	flags.StringVar(&o.jointRank, "joint-rank", "", "local SVJRNK01 content ensemble for HTTP -result (fixed syntax options)")
	flags.StringVar(&o.httpSemantic, "http-semantic-rank", "", "local SVHSRM01 for HTTP -result, with its SVSEMR01 teacher in -semantic-rank")
	flags.StringVar(&o.shadow, "shadow", "", "compact HTTP enforcement audit with exact scores (complete, partial or unknown input)")
	flags.StringVar(&o.format, "format", "framed", "binary input on stdin (framed)")
	flags.Int64Var(&o.maxBytes, "max-request-bytes", 128<<20, "maximum bytes per input frame")
	flags.BoolVar(&o.digest, "input-sha256", false, "include a per-input SHA-256 for local joins")
	flags.BoolVar(&o.names, "field-names", false, "include potentially sensitive field names in local output")
	flags.BoolVar(&o.spans, "field-spans", false, "include original half-open request byte ranges for fields when known")
	flags.BoolVar(&o.sourceMap, "source-map", false, "include wire and decoded entity offsets and bounded chunk mappings")
	flags.StringVar(&o.structure, "structure", "off", "syntax telemetry: off or all, and for HTTP also container, adaptive or selected")
	flags.BoolVar(&o.origins, "structure-evidence", false, "include retained syntax intervals in both track and field or segment coordinates")
	o.limits.Bind(flags)
	flags.BoolVar(&o.all, "all-fields", false, "include every admitted field, even when not retained")
	flags.StringVar(&o.profile, "profile", "", "HTTP profile input of trusted benign frames only")
	flags.BoolVar(&o.closed, "closed", false, "report closed-service violations separately from attack verdicts")
	flags.IntVar(&o.dim, "dim", 128, "payload model width (64 or 128)")
	cfg := &o.cfg
	flags.IntVar(&cfg.Limits.MaxRegions, "max-fields", cfg.Limits.MaxRegions, "maximum admitted HTTP fields")
	flags.IntVar(&cfg.Limits.MaxBytes, "max-payload-bytes", cfg.Limits.MaxBytes, "maximum admitted field bytes")
	flags.IntVar(&cfg.MaxDecodeBytes, "max-decode-bytes", cfg.MaxDecodeBytes, "maximum decoded bytes per stage")
	flags.IntVar(&o.budget.StandardBytes, "standard-bytes", 0, "reserve upper payload and field limits for plain bodies and uploads (zero for uniform limits)")
	flags.BoolVar(&o.budget.RecordReserve, "record-reserve", false, "share the reserve across JSON and form fields, keeping -standard-bytes per field")
	flags.BoolVar(&cfg.ContentDecoded, "content-decoded", false, "trusted upstream has removed Content-Encoding")
	benchflag.BindFraming(flags, &o.framing)
	flags.IntVar(&cfg.Selection.MinK, "min-k", cfg.Selection.MinK, "minimum retained fields")
	flags.IntVar(&cfg.Selection.MaxK, "max-k", cfg.Selection.MaxK, "maximum retained fields, zero for no cap")
	flags.StringVar(&o.probeOrder, "selection-probe", "", "observe a second value selection (wire, length or window) without changing detection")
	flags.IntVar(&o.probeK, "probe-k", 0, "fixed probe K in 1..256 (zero mirrors bounded primary selection)")
	if err := flags.Parse(args); err != nil {
		return options{}, err
	}
	if flags.NArg() != 0 || o.format != "framed" || o.mode != "http" && o.mode != "payload" || o.maxBytes < 1 || o.maxBytes > 1<<32-1 {
		return options{}, errors.New("expected framed input, a positive u32 record limit and mode http or payload")
	}
	if o.origins && (o.structure == "off" || o.structure == "") {
		return options{}, errors.New("structure evidence requires syntax telemetry")
	}
	if o.result && (o.origins || o.names || o.spans || o.all || o.sourceMap || o.shadow != "" || o.probeOrder != "") {
		return options{}, errors.New("unified results exclude field traces, shadow decisions and probes")
	}
	if o.capture != "" && (!o.result || o.mode != "http" || o.capture != "complete" && o.capture != "partial" && o.capture != "unknown") {
		return options{}, errors.New("capture requires HTTP results and a complete, partial or unknown state")
	}
	if o.result && o.mode == "http" && o.capture == "" {
		o.capture = "unknown"
	}
	if err := o.limits.Check(o.structure != "off" && o.structure != ""); err != nil {
		return options{}, err
	}
	if o.mode == "payload" {
		var incompatible bool
		flags.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "mode", "format", "dim", "max-request-bytes", "input-sha256", "structure-bytes", "structure-tokens", "structure-depth", "structure-evidence", "inner-languages", "sql-relations", "html-attributes", "resource-relations", "payload-rank", "view-rank", "semantic-rank", "result":
			case "structure":
				incompatible = incompatible || o.structure != "off" && o.structure != "all"
			default:
				incompatible = true
			}
		})
		if incompatible || o.dim != 64 && o.dim != 128 {
			return options{}, errors.New("payload mode requires 64 or 128 dimensions and no HTTP options")
		}
		if o.payloadRank != "" && o.structure != "off" {
			return options{}, errors.New("payload ranking has its own fixed syntax profile")
		}
		if o.viewRank != "" && (!o.result || o.dim != 128 || o.payloadRank != "" || o.structure != "off") {
			return options{}, errors.New("view ranking requires 128d payload results without another ranker or syntax options")
		}
		if o.semanticRank != "" && (!o.result || o.dim != 128 || o.payloadRank != "" || o.viewRank != "" || o.structure != "off") {
			return options{}, errors.New("semantic ranking requires 128d payload results without another ranker or syntax options")
		}
	} else {
		if o.payloadRank != "" || o.viewRank != "" || o.semanticRank != "" && o.httpSemantic == "" {
			return options{}, errors.New("payload ranking requires payload mode")
		}
		if o.httpSemantic != "" && (!o.result || o.semanticRank == "" || o.fieldRank != "" || o.jointRank != "" || o.structure != "off") {
			return options{}, errors.New("HTTP semantic ranking requires -result and -semantic-rank without other field or syntax options")
		}
		if o.fieldRank != "" && o.structure != "off" {
			return options{}, errors.New("field ranking has its own fixed syntax profile")
		}
		if o.jointRank != "" && (!o.result || o.fieldRank != "" || o.structure != "off") {
			return options{}, errors.New("joint ranking requires HTTP -result without other field or syntax options")
		}
		if o.shadow != "" {
			if o.shadow != "complete" && o.shadow != "partial" && o.shadow != "unknown" {
				return options{}, errors.New("shadow expects complete, partial or unknown input")
			}
			if o.names || o.all || o.spans || o.sourceMap || o.probeOrder != "" || o.structure != "off" {
				return options{}, errors.New("compact shadow audit excludes field traces, structure and probes")
			}
		}
		if _, err := secvec.ParseHTTPStructureMode(o.structure); err != nil {
			return options{}, err
		}
		if o.budget.RecordReserve && o.budget.StandardBytes <= 0 {
			return options{}, errors.New("-record-reserve requires positive -standard-bytes")
		}
		if o.dim != 128 || o.closed && o.profile == "" || o.budget.StandardBytes < 0 || cfg.Limits.MaxRegions <= 0 || cfg.Limits.MaxBytes <= 0 || cfg.MaxDecodeBytes <= 0 {
			return options{}, errors.New("HTTP replay requires positive budgets and a trusted profile for closed mode")
		}
		explicitMinK := false
		flags.Visit(func(f *flag.Flag) {
			if f.Name == "min-k" {
				explicitMinK = true
			}
		})
		if explicitMinK && cfg.Selection.MinK > 0 {
			cfg.DisableSparseActive = true
		}
		if cfg.Selection.MaxK > 0 && cfg.Selection.MaxK < c.Selection.MinK {
			// A single -max-k 1 is a useful ablation. Never silently
			// override an explicit incompatible pair.
			if !explicitMinK {
				cfg.Selection.MinK = cfg.Selection.MaxK
			}
		}
		k := cfg.Selection
		if k.MinK < 0 || k.MaxK < 0 || k.MaxK > 0 && k.MinK > k.MaxK {
			return options{}, errors.New("invalid HTTP selection limits")
		}
		if _, err := o.probeConfig(); err != nil {
			return options{}, err
		}
	}
	return o, nil
}

func walk(src io.Reader, limit int64, visit func(offline.Frame) error) error {
	r := bufio.NewReaderSize(src, 128<<10)
	var buf []byte
	for i := 1; ; i++ {
		frame, err := offline.ReadFrame(r, limit, buf)
		if err == io.EOF {
			if i == 1 {
				return errors.New("empty input")
			}
			return nil
		}
		if err == nil {
			err = visit(frame)
		}
		if err != nil {
			return fmt.Errorf("frame %d: %w", i, err)
		}
		if n := len(frame.Raw); n > cap(buf) && n <= 1<<20 {
			buf = frame.Raw
		}
	}
}

func buildProfile(o options) (*secvec.HTTPProfile, error) {
	if o.profile == "" {
		return nil, nil
	}
	f, err := os.Open(o.profile)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := secvec.NewHTTPProfileBuilder(4096, 65536, 64)
	if err != nil {
		return nil, err
	}
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	w.SetFramingOptions(o.framing)
	if err := w.SetByteBudget(o.budget); err != nil {
		return nil, err
	}
	err = walk(f, o.maxBytes, func(r offline.Frame) error {
		if r.Label != 0 {
			return errors.New("untrusted profile label")
		}
		return b.ObserveTrusted(r.Raw, o.cfg, &w)
	})
	if err != nil {
		return nil, err
	}
	p, err := b.Freeze()
	if err == nil && o.closed {
		return p.AuditClosedService()
	}
	return p, err
}

func run(o options, src io.Reader, dst io.Writer) error {
	buf := bufio.NewWriterSize(dst, 128<<10)
	enc := json.NewEncoder(buf)
	var visit func(offline.Frame) error
	if o.mode == "http" {
		d, err := secvec.DefaultHTTPDetector()
		if err != nil {
			return err
		}
		p, err := buildProfile(o)
		if err != nil {
			return err
		}
		s := httpStream{o: o, d: d, profile: p, enc: enc}
		defer s.w.Close()
		s.w.SetFramingOptions(o.framing)
		if err := s.enableProbe(); err != nil {
			return err
		}
		mode, err := secvec.ParseHTTPStructureMode(o.structure)
		if err != nil {
			return err
		}
		if o.httpSemantic != "" {
			b, err := offline.ReadRanker(o.semanticRank)
			if err != nil {
				return err
			}
			teacher, err := secvec.DecodePayloadSemanticRankModel(b)
			if err != nil {
				return err
			}
			b, err = offline.ReadRanker(o.httpSemantic)
			if err != nil {
				return err
			}
			if s.semantic, err = secvec.DecodeHTTPSemanticRankModel(b, teacher); err != nil {
				return err
			}
			s.semanticWork = new(secvec.HTTPSemanticWorkspace)
			defer s.semanticWork.Close()
			s.semanticWork.SetFramingOptions(o.framing)
			if err = s.semanticWork.SetByteBudget(o.budget); err != nil {
				return err
			}
		} else if o.jointRank != "" {
			b, err := offline.ReadRanker(o.jointRank)
			if err != nil {
				return err
			}
			if s.joint, err = secvec.DecodeHTTPJointRankModel(b); err != nil {
				return err
			}
			if err = s.w.SetStructureOptions(secvec.JointRankStructure()); err != nil {
				return err
			}
		} else if o.fieldRank != "" {
			b, err := offline.ReadRanker(o.fieldRank)
			if err != nil {
				return err
			}
			if s.ranker, err = secvec.DecodeHTTPFieldRankModel(b); err != nil {
				return err
			}
			if err = s.w.SetStructureOptions(secvec.FieldRankStructure()); err != nil {
				return err
			}
		} else if mode != secvec.HTTPStructureOff {
			options := secvec.HTTPStructureOptions{Mode: mode, Track: o.limits.Track(), CookiePercent: o.limits.CookiePercent}
			if !o.result {
				s.observed = make(map[int]fieldSyntax)
				options.Visit = s.observe
			}
			if err := s.w.SetStructureOptions(options); err != nil {
				return err
			}
		}
		if err := s.w.SetByteBudget(o.budget); err != nil {
			return err
		}
		visit = s.row
		if o.result {
			visit = s.resultRow
		} else if o.shadow != "" {
			visit = s.shadowRow
		}
	} else {
		get := secvec.DefaultPayloadModel
		if o.dim == 64 {
			get = secvec.DefaultPayloadModel64
		}
		m, err := get()
		if err != nil {
			return err
		}
		var ranker *secvec.PayloadRankModel
		var views *secvec.PayloadViewRankModel
		var semantic *secvec.PayloadSemanticRankModel
		if o.semanticRank != "" {
			data, err := offline.ReadRanker(o.semanticRank)
			if err != nil {
				return err
			}
			semantic, err = secvec.DecodePayloadSemanticRankModel(data)
			if err != nil {
				return err
			}
		}
		if o.viewRank != "" {
			data, err := offline.ReadRanker(o.viewRank)
			if err != nil {
				return err
			}
			views, err = secvec.DecodePayloadViewRankModel(data)
			if err != nil {
				return err
			}
		}
		if o.payloadRank != "" {
			data, err := offline.ReadRanker(o.payloadRank)
			if err != nil {
				return err
			}
			ranker, err = secvec.DecodePayloadRankModel(data)
			if err != nil {
				return err
			}
		}
		visit = func(f offline.Frame) error {
			if semantic != nil {
				r, aux, err := m.DetectPayloadSemanticResult(f.Raw, semantic)
				if err != nil {
					return err
				}
				row := o.resultRecord(f, r)
				row.SemanticRank = &aux
				return enc.Encode(row)
			}
			if views != nil {
				r, aux, err := m.DetectPayloadViewResult(f.Raw, views)
				if err != nil {
					return err
				}
				row := o.resultRecord(f, r)
				row.ViewRank = &aux
				return enc.Encode(row)
			}
			if o.result {
				opt := secvec.PayloadResultOptions{Ranker: ranker}
				if o.structure == "all" {
					opt.Syntax = o.limits.Track()
				}
				r, err := m.DetectPayloadResult(f.Raw, opt)
				if err != nil {
					return err
				}
				return enc.Encode(o.resultRecord(f, r))
			}
			row := payloadRow{record: o.record(f)}
			var r secvec.PayloadDetection
			var err error
			if ranker != nil {
				var aux secvec.PayloadRank
				r, aux, err = m.DetectPayloadWithRank(f.Raw, ranker)
				row.Rank = &aux
			} else if o.structure == "all" {
				r, err = m.DetectPayloadWithStructure(f.Raw, o.limits.Track(), func(p secvec.PayloadStructure) { row.observe(p, o.origins) })
			} else {
				r, err = m.DetectPayload(f.Raw)
			}
			if err != nil {
				return err
			}
			row.Alert, row.Review, row.Incomplete, row.Detected = r.Alert, r.Review, r.Incomplete, r.Prediction.IsAttack
			if r.Incomplete {
				row.Issues = 1
			}
			row.Segments, row.PayloadBytes = r.Segments, r.ScannedBytes
			row.Source, row.ClassifierFamily, row.ClassifierScore = r.Source, r.Prediction.Label, r.Prediction.AttackProb
			row.Family, row.Tier, row.Score, row.Credibility = r.Family, r.Prediction.Tier, r.Risk, r.Prediction.Credibility
			row.Evidence = []secvec.PayloadMatch{}
			if r.Evidence.Localized {
				row.Evidence = append(row.Evidence, r.Evidence)
			}
			return enc.Encode(&row)
		}
	}
	if err := walk(src, o.maxBytes, visit); err != nil {
		return err
	}
	return buf.Flush()
}

func (o options) record(f offline.Frame) record {
	r := record{Schema: "secvec.replay.v1", Mode: o.mode, ID: f.ID, Y: f.Label, Bytes: len(f.Raw)}
	if o.digest {
		hash := sha256.Sum256(f.Raw)
		r.InputSHA256 = hex.EncodeToString(hash[:])
	}
	return r
}

func main() {
	o, err := parse(os.Args[1:], os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err == nil {
		err = run(o, os.Stdin, os.Stdout)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
