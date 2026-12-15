//go:build secvec_training && minirehs_regions

package main

import (
	"encoding/binary"
	"io"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/offline"
)

// SVSI0001 contains one fixed-width little-endian row per frame.
// Only a single segment can be interpreted as a whole value. Otherwise
// Count is still the true number of segments but Retained and every
// feature are zero. A partially observed interpretation remains visible.
// All three masks use one bit per FieldEncoding, including identity bit
// zero in Complete. Candidates and Terminal exclude identity.
type interpretationRow struct {
	metadata
	Candidates, Terminal, Complete uint32
	Lexical                        secvec.PVec2x
	Views                          [len(secvec.PayloadInterpretations{})]interpretationView
}

type interpretationView struct {
	Bytes, Status, Changes, Mapped uint32
	ErrorAt                        int32
	Vector                         secvec.InterpretationVector
}

func (e *exporter) interpretations(f offline.Frame, out io.Writer) error {
	return e.writeViews(f, out, nil)
}

// Each SVSG0001 row is an SVSI0001 row followed by 7 little-endian
// 4096-bit sketches in the same order. Unretained rows have zero sketches.
type gramSuffix [len(secvec.PayloadInterpretations{})]ragel.FieldGrams

func (e *exporter) grams(f offline.Frame, out io.Writer) error {
	return e.writeViews(f, out, new(gramSuffix))
}

func (e *exporter) writeViews(f offline.Frame, out io.Writer, grams *gramSuffix) error {
	var row interpretationRow
	var views secvec.PayloadInterpretations
	save := func(p secvec.PayloadInterpretation) {
		if p.Length != len(f.Raw) {
			return
		}
		if p.Encoding == 0 {
			row.Lexical = p.Lexical
		}
		views[p.Encoding] = p.Interpretation
	}
	var r secvec.PayloadDetection
	var err error
	if grams == nil {
		r, err = e.m.DetectPayloadWithInterpretations(f.Raw, secvec.PayloadInterpretationOptions(), save)
	} else {
		r, err = e.m.DetectPayloadWithGrams(f.Raw, func(p secvec.PayloadInterpretation, g ragel.FieldGrams) {
			if p.Length == len(f.Raw) {
				grams[p.Encoding] = g
				save(p)
			}
		})
	}
	if err != nil {
		return err
	}
	row.metadata = meta(f, r.Alert, r.Review, r.Incomplete)
	row.Count = uint32(r.Segments)
	if r.Segments == 1 {
		row.Retained, row.Index = 1, 0
		all, end := views.Alternatives()
		row.Candidates, row.Terminal = uint32(all), uint32(end)
		for i, v := range views {
			if !v.Track.Present {
				continue
			}
			row.Observed++
			if v.Complete() {
				row.Complete |= 1 << i
			} else {
				row.Limited++
			}
			row.Views[i] = interpretationView{Bytes: uint32(v.Track.Bytes), Status: uint32(v.Track.Status),
				Changes: v.Changes, Mapped: v.Mapped, ErrorAt: int32(v.ErrorAt), Vector: v.Vector}
		}
	}
	if err := binary.Write(out, binary.LittleEndian, &row); err != nil || grams == nil {
		return err
	}
	return binary.Write(out, binary.LittleEndian, grams)
}
