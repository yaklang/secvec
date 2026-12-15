//go:build minirehs_regions && secvec_training

package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/offline"
)

// SVHS0001, uint32 width, SHA-256 of the exact payload teacher. Each
// semanticRequest is followed by Scored value records in native rank
// order. No rank is reassigned to close gaps. All numbers are little
// endian. Only X is model input. Never publish the observations.
type semanticRequest struct {
	ID, Bytes, Fields, Selected, Scored, Scalars, Unavailable, Identifiers uint32
	Incomplete                                                             uint32
	Digest                                                                 [sha256.Size]byte
}

type semanticValue struct {
	Index, Rank, Start, End uint32
	Location, Container     uint32
	WireDigest              [sha256.Size]byte
	X                       [secvec.HTTPSemanticWidth]float32
}

func exportSemanticHTTP(path string, src io.Reader, dst io.Writer) error {
	b, err := offline.ReadRanker(path)
	if err != nil {
		return err
	}
	teacher, err := secvec.DecodePayloadSemanticRankModel(b)
	if err != nil {
		return err
	}
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		return err
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		return err
	}
	var w secvec.HTTPSemanticWorkspace
	defer w.Close()
	in := bufio.NewReaderSize(src, 128<<10)
	out := bufio.NewWriterSize(dst, 128<<10)
	write := func(x any) error { return binary.Write(out, binary.LittleEndian, x) }
	if err := write([]byte("SVHS0001")); err != nil {
		return err
	}
	if err := write(uint32(secvec.HTTPSemanticWidth)); err != nil {
		return err
	}
	if err := write(sha256.Sum256(b)); err != nil {
		return err
	}
	var raw []byte
	var slots []semanticValue
	for {
		frame, err := offline.ReadFrame(in, 128<<20, raw)
		if err == io.EOF {
			return out.Flush()
		}
		if err != nil {
			return err
		}
		raw = frame.Raw
		slots = slots[:0]
		visit := func(v secvec.HTTPSemanticObservation) error {
			loc, kind, _, _ := contextCodes(&secvec.HTTPFieldTrace{Location: v.Location, Container: v.Container})
			lo, hi := v.Wire.Start, v.Wire.End
			if loc == 0 || lo < 0 || hi < lo || hi > len(raw) || len(v.Vector) != secvec.HTTPSemanticWidth {
				return errors.New("inconsistent HTTP semantic observation")
			}
			row := semanticValue{Index: uint32(v.Index), Rank: uint32(v.Rank), Start: uint32(lo), End: uint32(hi), Location: uint32(loc), Container: uint32(kind)}
			if hi > lo {
				row.WireDigest = sha256.Sum256(raw[lo:hi])
			}
			copy(row.X[:], v.Vector)
			slots = append(slots, row)
			return nil
		}
		r, q, err := d.ObserveSemanticInto(raw, cfg, nil, &w, secvec.HTTPInputComplete, teacher, visit)
		if err != nil {
			return fmt.Errorf("frame %d: %w", frame.ID, err)
		}
		if q.Scored != len(slots) || q.Scored+q.Unavailable+q.Scalars+q.Identifiers != r.Coverage.Selected {
			return fmt.Errorf("frame %d: inconsistent field counts", frame.ID)
		}
		h := semanticRequest{ID: frame.ID, Bytes: uint32(len(raw)), Fields: uint32(r.Coverage.Fields),
			Selected: uint32(r.Coverage.Selected), Scored: uint32(q.Scored), Scalars: uint32(q.Scalars),
			Unavailable: uint32(q.Unavailable), Identifiers: uint32(q.Identifiers), Digest: sha256.Sum256(raw)}
		if !r.Coverage.Complete {
			h.Incomplete = 1
		}
		if err := write(&h); err != nil {
			return err
		}
		if err := write(slots); err != nil {
			return err
		}
	}
}
