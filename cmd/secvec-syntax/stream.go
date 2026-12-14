package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/offline"
)

// Mapping commits to successive big-endian pairs (raw start, raw end)
// for each mapped output byte. Computing this digest is intentionally
// confined to the offline diagnostic tool.
type projection struct {
	Summary *ragel.SyntaxSummary `json:"summary"`
	ErrorAt int                  `json:"error_at"`
	Changes uint32               `json:"changes"`
	Mapped  uint32               `json:"mapped"`
	Limited bool                 `json:"map_limit"`
	Mapping string               `json:"map_sha256"`
}

func project(x *ragel.FieldSyntax) *projection {
	if x == nil {
		return nil
	}
	h := sha256.New()
	var pair [8]byte
	for i := uint32(0); i < x.Mapped; i++ {
		lo, hi, ok := x.RawRange(i, i+1)
		if !ok || hi <= lo {
			panic("invalid field range")
		}
		binary.BigEndian.PutUint32(pair[:4], lo)
		binary.BigEndian.PutUint32(pair[4:], hi)
		h.Write(pair[:])
	}
	return &projection{x.Summary, x.ErrorAt, x.Changes, x.Mapped, x.MapLimited, hex.EncodeToString(h.Sum(nil))}
}
func digest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// A trivial program exercises the production streaming kernel and its
// normalizer. The flag is never used to choose grammars or score inputs.
func (c config) stream(in io.Reader, out io.Writer) error {
	b := ragel.NewBuilder()
	b.RuleFlag(b.Flag("separator"), b.LitI(" "))
	p, err := b.Compile()
	if err != nil {
		return err
	}
	defer p.Close()
	if c.backend == "pure" {
		p = p.PureGoView()
	}
	sc, err := p.NewScratch()
	if err != nil {
		return err
	}
	defer sc.Close()
	c.opts.IncludeBase64 = true
	if err = sc.SetSyntax(c.opts); err != nil {
		return err
	}
	opts := ragel.StreamOptions{EnableInlineDecode: true, EnableBase64Peek: true, SkipLegacyMaterialize: true}
	enc := json.NewEncoder(out)
	var reuse []byte
	for {
		f, err := offline.ReadFrame(in, 128<<20, reuse)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		reuse = f.Raw
		if _, err = p.ScanStream(f.Raw, 0, opts, sc); err != nil {
			return err
		}
		record := observation{
			ID: f.ID, SHA: digest(f.Raw), Summary: sc.TrackSyntax(ragel.TrackRaw), Field: project(sc.FieldSyntax()),
			Normalized: sc.TrackSyntax(ragel.TrackDecoded),
			Inner:      sc.InnerSyntax(ragel.TrackRaw), FieldInner: sc.FieldInnerSyntax(),
			NormInner: sc.InnerSyntax(ragel.TrackDecoded), Base64Inner: sc.InnerSyntax(ragel.TrackBase64),
			SQL: projectSQL(sc.SQLRelations(ragel.TrackRaw), nil), FieldSQL: projectFieldSQL(sc.FieldSQLRelations(), sc.FieldSyntax()),
			NormSQL: projectTrackSQL(sc, ragel.TrackDecoded), Base64SQL: projectTrackSQL(sc, ragel.TrackBase64),
			HTML: projectHTML(sc.HTMLAttributes(ragel.TrackRaw), nil), FieldHTML: projectFieldHTML(sc.FieldHTMLAttributes(), sc.FieldSyntax()),
			NormHTML: projectTrackHTML(sc, ragel.TrackDecoded), Base64HTML: projectTrackHTML(sc, ragel.TrackBase64),
		}
		if record.Normalized != nil {
			record.NormalizedSHA = digest(sc.NormBytes())
		}
		if record.Base64 = sc.TrackSyntax(ragel.TrackBase64); record.Base64 != nil {
			record.Base64SHA = digest(sc.B64Bytes())
		}
		if err = enc.Encode(record); err != nil {
			return err
		}
	}
}
