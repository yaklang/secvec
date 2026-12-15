//go:build secvec_training && minirehs_regions

// Command secvec-structure exports fixed-width training observations from
// framed stdin. Output starts with SVSP0001 (payload) or SVSH0001 (HTTP).
// Each row is the little-endian serialization of payloadRow or httpRow below.
// With -inner-languages, the magic ends in 0002. Each original row
// then has a payloadInner or httpInner suffix. The prefix is unchanged.
// With -sequence, the magic ends in 0003 (without inner) or 0004
// (with inner). A payloadSequence or httpSequence follows each row,
// after the optional inner suffix.
// For payloads -footprint adds four to the schema version and appends
// a payloadFootprint. -markup-relations adds eight to the payload
// schema version and appends a payloadMarkup. -sql-roles adds sixteen
// and appends a payloadSQL. -script-relations adds thirty-two and
// appends a payloadScript. -resource-relations adds sixty-four and
// appends a payloadResources after the other optional suffixes.
// HTTP -set-size selects SVSK0001 with a header and ranked field
// observations. See set.go for the exact layout and missing-view flags.
// -mode interpretations uses a separate SVSI0001 layout. See interpretations.go.
// -mode grams appends one sketch per interpretation in SVSG0001.
// -mode http-semantic exports SVHS0001 features for a single held-out
// fold with -teacher. Supply complete, independently framed requests.
// Keep the output private. Metadata, including the SHA and outcome flags,
// is for joins and quality checks only. Labels stay in the caller's manifest.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/offline"
)

type metadata struct {
	ID, Bytes, Flags, Count, Observed, Limited, Retained, Index uint32
	SHA256                                                      [32]byte
}

func meta(f offline.Frame, alert, review, partial bool) metadata {
	m := metadata{ID: f.ID, Bytes: uint32(len(f.Raw)), SHA256: sha256.Sum256(f.Raw), Index: ^uint32(0)}
	if alert {
		m.Flags |= 1
	}
	if review {
		m.Flags |= 2
	}
	if partial {
		m.Flags |= 4
	}
	return m
}

type paired struct {
	Lexical   secvec.PVec2x
	Structure secvec.StructuralVector
}
type payloadRow struct {
	Meta   metadata
	Winner paired
	Peak   secvec.StructuralVector
}
type httpRow struct {
	Meta      metadata
	Global    secvec.HTTPGlobalVector
	First     secvec.StructuralVector
	Peak      secvec.StructuralVector
	Local     [128]float32            // existing multi-vector local pool, zero-padded
	Structure secvec.StructuralVector // rank-weighted mean over observed retained values
}

type payloadInner struct {
	Winner, Peak secvec.InnerVector
}
type httpInner struct {
	First, Peak, Local secvec.InnerVector
}

type payloadSequence struct {
	Winner, Peak secvec.SequenceVector
}

type payloadFootprint struct {
	Winner, Peak secvec.FootprintVector
}

type payloadMarkup struct {
	Winner, Peak secvec.MarkupVector
}

type payloadSQL struct {
	Winner, Peak secvec.SQLRoleVector
}

type payloadScript struct {
	Winner, Peak secvec.ScriptVector
}

type payloadResources struct {
	Winner, Peak secvec.ResourceVector
}

type httpSequence struct {
	First, Peak, Local secvec.SequenceVector
}

type exporter struct {
	set        setOptions
	trace      []secvec.HTTPFieldTrace
	m          *secvec.Model
	d          *secvec.HTTPDetector
	w          secvec.HTTPRegionWorkspace
	cfg        secvec.HTTPMultiConfig
	segments   []paired
	track      ragel.SyntaxOptions
	inner      []secvec.InnerVector
	sequences  []secvec.SequenceVector
	footprints []secvec.FootprintVector
	markup     []secvec.MarkupVector
	sqlRoles   []secvec.SQLRoleVector
	scripts    []secvec.ScriptVector
	resources  []secvec.ResourceVector
	peak       secvec.SequenceVector
}

func (e *exporter) payload(f offline.Frame, out io.Writer) error {
	var row payloadRow
	var extra payloadInner
	var seq payloadSequence
	var spatial payloadFootprint
	var links payloadMarkup
	var sql payloadSQL
	var script payloadScript
	var resources payloadResources
	e.resources = e.resources[:0]
	e.scripts = e.scripts[:0]
	e.sqlRoles = e.sqlRoles[:0]
	e.markup = e.markup[:0]
	e.footprints = e.footprints[:0]
	e.segments = e.segments[:0]
	e.inner = e.inner[:0]
	e.sequences = e.sequences[:0]
	var limited uint32
	r, err := e.m.DetectPayloadWithStructure(f.Raw, e.track, func(p secvec.PayloadStructure) {
		if p.Structure.Limited() {
			limited++
		}
		e.segments = append(e.segments, paired{p.Lexical, p.Structure.Vector})
		if e.track.ResourceRelations {
			e.resources = append(e.resources, p.Structure.Resources)
			for i, x := range p.Structure.Resources {
				resources.Peak[i] = max(resources.Peak[i], x)
			}
		}
		if e.track.JavaScriptRelations {
			e.scripts = append(e.scripts, p.Structure.Script)
			for i, x := range p.Structure.Script {
				script.Peak[i] = max(script.Peak[i], x)
			}
		}
		if e.track.SQLRelations {
			e.sqlRoles = append(e.sqlRoles, p.Structure.SQLRoles)
			for i, x := range p.Structure.SQLRoles {
				sql.Peak[i] = max(sql.Peak[i], x)
			}
		}
		if e.track.MarkupRelations {
			e.markup = append(e.markup, p.Structure.Markup)
			for i, x := range p.Structure.Markup {
				links.Peak[i] = max(links.Peak[i], x)
			}
		}
		if e.track.Footprint {
			e.footprints = append(e.footprints, p.Structure.Footprint)
			for i, x := range p.Structure.Footprint {
				spatial.Peak[i] = max(spatial.Peak[i], x)
			}
		}
		for i, x := range p.Structure.Vector {
			row.Peak[i] = max(row.Peak[i], x)
		}
		if e.track.Sequence {
			e.sequences = append(e.sequences, p.Structure.Sequence)
			for i, x := range p.Structure.Sequence {
				seq.Peak[i] = max(seq.Peak[i], x)
			}
		}
		if e.track.InnerLanguages != 0 {
			e.inner = append(e.inner, p.Structure.Inner.Vector)
			for i, x := range p.Structure.Inner.Vector {
				extra.Peak[i] = max(extra.Peak[i], x)
			}
		}
	})
	if err != nil {
		return err
	}
	if len(e.segments) != r.Segments {
		return errors.New("segment coverage mismatch")
	}
	row.Meta = meta(f, r.Alert, r.Review, r.Incomplete)
	row.Meta.Count = uint32(len(e.segments))
	row.Meta.Observed = row.Meta.Count
	row.Meta.Limited = limited
	if len(e.segments) != 0 {
		if uint(r.Evidence.Index) >= uint(len(e.segments)) {
			return errors.New("invalid evidence index")
		}
		row.Meta.Index = uint32(r.Evidence.Index)
		row.Meta.Retained = 1
		row.Winner = e.segments[r.Evidence.Index]
		if e.track.ResourceRelations {
			resources.Winner = e.resources[r.Evidence.Index]
		}
		if e.track.JavaScriptRelations {
			script.Winner = e.scripts[r.Evidence.Index]
		}
		if e.track.SQLRelations {
			sql.Winner = e.sqlRoles[r.Evidence.Index]
		}
		if e.track.MarkupRelations {
			links.Winner = e.markup[r.Evidence.Index]
		}
		if e.track.Footprint {
			spatial.Winner = e.footprints[r.Evidence.Index]
		}
		if len(e.sequences) != 0 {
			seq.Winner = e.sequences[r.Evidence.Index]
		}
		if len(e.inner) != 0 {
			extra.Winner = e.inner[r.Evidence.Index]
		}
	}
	if err := binary.Write(out, binary.LittleEndian, &row); err != nil {
		return err
	}
	if e.track.InnerLanguages != 0 {
		if err := binary.Write(out, binary.LittleEndian, &extra); err != nil {
			return err
		}
	}
	if e.track.Sequence {
		if err := binary.Write(out, binary.LittleEndian, &seq); err != nil {
			return err
		}
	}
	if e.track.Footprint {
		if err := binary.Write(out, binary.LittleEndian, &spatial); err != nil {
			return err
		}
	}
	if e.track.MarkupRelations {
		if err := binary.Write(out, binary.LittleEndian, &links); err != nil {
			return err
		}
	}
	if e.track.SQLRelations {
		if err := binary.Write(out, binary.LittleEndian, &sql); err != nil {
			return err
		}
	}
	if e.track.JavaScriptRelations {
		if err := binary.Write(out, binary.LittleEndian, &script); err != nil {
			return err
		}
	}
	if e.track.ResourceRelations {
		return binary.Write(out, binary.LittleEndian, &resources)
	}
	return nil
}
func (e *exporter) http(f offline.Frame, out io.Writer) error {
	e.peak = secvec.SequenceVector{}
	var r secvec.HTTPDetection
	var err error
	if e.set.size > 0 {
		r, e.trace, err = e.d.DetectTraceInto(f.Raw, e.cfg, nil, &e.w, e.trace)
	} else {
		r, err = e.d.DetectInto(f.Raw, e.cfg, nil, &e.w)
	}
	if err != nil {
		return err
	}
	x := e.w.TrainingMultiVector(r.Regions)
	peak, stats := e.w.StructureSummary()
	row := httpRow{Peak: peak, Meta: meta(f, r.Alert, r.Review, r.Incomplete)}
	var extra httpInner
	var seq httpSequence
	copy(row.Global[:], x[:128])
	copy(row.Local[:], x[128:])
	row.Meta.Count = uint32(stats.Admitted)
	row.Meta.Observed = uint32(stats.Observed)
	row.Meta.Limited = uint32(stats.Limited)
	row.Meta.Retained = uint32(stats.Retained)
	var sum float32
	for i := range r.Regions.Fields {
		v := &r.Regions.Fields[i]
		p, ok := e.w.RegionStructure(i)
		if !ok || v.Identifier {
			continue
		}
		if i == 0 {
			row.Meta.Index = uint32(v.Index)
			row.First = p.Vector
			extra.First = p.Inner.Vector
			seq.First = p.Sequence
		}
		weight := v.Rank*v.Rank + .0001
		sum += weight
		for j, a := range p.Vector {
			row.Structure[j] += weight * a
		}
		if e.track.Sequence {
			for j, a := range p.Sequence {
				seq.Local[j] += weight * a
			}
		}
		if e.track.InnerLanguages != 0 {
			for j, a := range p.Inner.Vector {
				extra.Local[j] += weight * a
			}
		}
	}
	if sum > 0 {
		for i := range row.Structure {
			row.Structure[i] /= sum
		}
	}
	if err := binary.Write(out, binary.LittleEndian, &row); err != nil {
		return err
	}
	if e.track.InnerLanguages != 0 {
		extra.Peak, _ = e.w.InnerSummary()
		if sum > 0 {
			for i := range extra.Local {
				extra.Local[i] /= sum
			}
		}
		if err := binary.Write(out, binary.LittleEndian, &extra); err != nil {
			return err
		}
	}
	if e.track.Sequence {
		seq.Peak = e.peak
		if sum > 0 {
			for i := range seq.Local {
				seq.Local[i] /= sum
			}
		}
		if err := binary.Write(out, binary.LittleEndian, &seq); err != nil {
			return err
		}
	}
	if e.set.size > 0 {
		return e.writeSet(out, r.Regions)
	}
	return nil
}
func export(mode, structure string, inner ragel.SyntaxLanguage, sequence bool, src io.Reader, dst io.Writer) error {
	return exportSet(mode, structure, inner, sequence, setOptions{}, src, dst)
}

func exportSet(mode, structure string, inner ragel.SyntaxLanguage, sequence bool, set setOptions, src io.Reader, dst io.Writer) error {
	if mode == "http-semantic" || set.teacher != "" {
		if mode != "http-semantic" || set.teacher == "" || structure != "all" || inner != 0 || sequence || set != (setOptions{teacher: set.teacher}) {
			return errors.New("http-semantic requires -teacher and a fixed observation profile")
		}
		return exportSemanticHTTP(set.teacher, src, dst)
	}
	if set.size < 0 || set.fixed && set.size == 0 || set.size != 0 && mode != "http" {
		return errors.New("set-size is HTTP only and fixed-k requires a positive set-size")
	}
	e := exporter{set: set}
	if set.footprint && mode == "http" && set.size == 0 {
		return errors.New("HTTP footprints require a positive set-size")
	}
	e.track = ragel.SyntaxOptions{Languages: ragel.SyntaxAll, IncludeBase64: true, InnerLanguages: inner, Sequence: sequence}
	e.track.Footprint = set.footprint
	if set.markup && mode == "http" && set.size == 0 {
		return errors.New("HTTP markup relations require a positive set-size")
	}
	e.track.MarkupRelations = set.markup
	if set.sqlRoles && mode == "http" && set.size == 0 {
		return errors.New("HTTP SQL roles require a positive set-size")
	}
	e.track.SQLRelations = set.sqlRoles
	if set.script && mode == "http" && set.size == 0 {
		return errors.New("HTTP script relations require a positive set-size")
	}
	e.track.JavaScriptRelations = set.script
	if set.resource && mode == "http" && set.size == 0 {
		return errors.New("HTTP resource relations require a positive set-size")
	}
	e.track.ResourceRelations = set.resource
	if set.fieldProfile && (mode != "http" || set.size == 0) {
		return errors.New("field-profile requires HTTP ranked field export")
	}
	e.track.FieldProfile = set.fieldProfile
	defer e.w.Close()
	var err error
	encode := e.payload
	magic := "SVSP"
	switch mode {
	case "interpretations", "grams":
		if structure != "all" || inner != 0 || sequence || set != (setOptions{}) {
			return errors.New("interpretations requires the fixed whole-value observation profile")
		}
		magic, encode = "SVSI", e.interpretations
		if mode == "grams" {
			magic, encode = "SVSG", e.grams
		}
		e.m, err = secvec.DefaultPayloadModel()
	case "payload":
		if structure != "all" {
			return errors.New("field selection is HTTP only")
		}
		e.m, err = secvec.DefaultPayloadModel()
	case "http":
		magic, encode = "SVSH", e.http
		observe, errMode := secvec.ParseHTTPStructureMode(structure)
		if errMode != nil || observe == secvec.HTTPStructureOff {
			return errors.New("choose all, container, adaptive or selected")
		}
		if e.cfg, err = secvec.DefaultHTTPScreenConfig(); err != nil {
			return err
		}
		if set.size > 0 {
			if err = e.prepareSet(); err != nil {
				return err
			}
		}
		if e.d, err = secvec.DefaultHTTPDetector(); err != nil {
			return err
		}
		opts := secvec.HTTPStructureOptions{Mode: observe, Track: e.track}
		if sequence {
			opts.Visit = func(_ int, p secvec.StructureProjection) {
				for i, x := range p.Sequence {
					e.peak[i] = max(e.peak[i], x)
				}
			}
		}
		err = e.w.SetStructureOptions(opts)
	default:
		return errors.New("choose payload, interpretations, grams, http or http-semantic")
	}
	if err != nil {
		return err
	}
	input := bufio.NewReaderSize(src, 128<<10)
	output := bufio.NewWriterSize(dst, 128<<10)
	if set.size > 0 {
		err = e.writeHeader(output)
	} else {
		version := 1
		if inner != 0 {
			version++
		}
		if sequence {
			version += 2
		}
		if set.footprint {
			version += 4
		}
		if set.markup {
			version += 8
		}
		if set.sqlRoles {
			version += 16
		}
		if set.script {
			version += 32
		}
		if set.resource {
			version += 64
		}
		_, err = fmt.Fprintf(output, "%s%04d", magic, version)
	}
	if err != nil {
		return err
	}
	var reuse []byte
	for {
		f, err := offline.ReadFrame(input, 128<<20, reuse)
		if err == io.EOF {
			return output.Flush()
		}
		if err != nil {
			return err
		}
		if err = encode(f, output); err != nil {
			return fmt.Errorf("frame %d: %w", f.ID, err)
		}
		reuse = f.Raw
	}
}
func main() {
	mode := flag.String("mode", "payload", "payload, interpretations, grams, http or http-semantic")
	structure := flag.String("structure", "all", "structure collection: all, container, adaptive or selected (HTTP only)")
	var inner ragel.SyntaxLanguage
	sequence := flag.Bool("sequence", false, "append token and grammar transition vectors")
	var set setOptions
	flag.StringVar(&set.teacher, "teacher", "", "out-of-fold SVSEMR01 model for http-semantic only")
	flag.BoolVar(&set.footprint, "footprint", false, "append per-track spatial coverage (HTTP requires -set-size)")
	flag.BoolVar(&set.markup, "markup-relations", false, "append HTML/XML ownership and distance features (HTTP requires -set-size)")
	flag.BoolVar(&set.sqlRoles, "sql-roles", false, "append SQL role and predicate features (HTTP requires -set-size)")
	flag.BoolVar(&set.script, "script-relations", false, "append script call and argument relations (HTTP requires -set-size)")
	flag.BoolVar(&set.resource, "resource-relations", false, "append HTML and CSS resource relations (HTTP requires -set-size)")
	flag.BoolVar(&set.fieldProfile, "field-profile", false, "append aligned field byte and syntax features (HTTP -set-size, add -sequence for transitions)")
	flag.IntVar(&set.size, "set-size", 0, "HTTP export width in ranked fields, with zero padding (0 for the legacy format)")
	flag.BoolVar(&set.fixed, "fixed-k", false, "also set the detector's selection budget to the export width (otherwise preserve adaptive selection)")
	offline.BindInnerLanguages(flag.CommandLine, &inner)
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := exportSet(*mode, *structure, inner, *sequence, set, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
