//go:build secvec_training && minirehs_regions

package main

import (
	"encoding/binary"
	"errors"
	"io"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

// SVSK0001 + setHeader, followed by records of exactly
// PrefixBytes + sizeof(setCounts) + Width * SlotBytes, little endian.
// Each prefix is the original HTTP record (including optional suffixes).
// Only the first Written slots are valid. The remaining slots are all zero.
// With setFootprint, each fieldSlot is followed by a FootprintVector,
// including the zero padding. With setFieldProfile a fieldProfile follows
// any footprint. With setMarkup a MarkupVector follows. With setSQLRoles
// an SQLRoleVector follows. With setScript a ScriptVector follows.
// With setResource a ResourceVector follows all other suffixes.
// All suffixes count toward SlotBytes.
// No label, field name or key sketch is exported in a slot.
type setOptions struct {
	teacher          string
	size             int
	fixed, footprint bool
	fieldProfile     bool
	markup           bool
	sqlRoles         bool
	script           bool
	resource         bool
}

type setHeader struct {
	Width, Options, PrefixBytes, SlotBytes uint32
}

const (
	setInner uint32 = 1 << iota
	setSequence
	setFixed
	setFootprint
	setFieldProfile
	setMarkup
	setSQLRoles
	setScript
	setResource
)

// Encoding identifies the declared field decoder. A nonzero encoding
// on a Cookie (Location 5) is an application hypothesis. If the observer
// is absent, all coordinates (including the presence indicator) are zero.
type fieldProfile struct {
	Encoding uint32
	Vector   secvec.FieldVector
}

type fieldSuffix struct {
	spatial  secvec.FootprintVector
	profile  fieldProfile
	markup   secvec.MarkupVector
	sqlRoles secvec.SQLRoleVector
	script   secvec.ScriptVector
	resource secvec.ResourceVector
}

// Selected counts the whole adaptive selection, including identifiers.
// Selected-Written counts observation truncation only. Deselected and
// Omitted describe the detector, before the export width is applied.
type setCounts struct {
	Selected, Written, Deselected, Omitted uint32
	Issues                                 uint32 // HTTPRegionReport.CoverageIssues
	MaxDeselected                          float32
}

const (
	slotPresent uint32 = 1 << iota
	slotIdentifier
	slotScalar
	slotNormalized
	slotIncomplete // content view
	slotStructure
	slotLimited // syntax observer
	slotBroken
	slotTruncated
	slotFormPlus
	slotInferredPlus
	slotUnfolded
)

// Index and Occurrence are zero based. The rank is given by slot order.
// Component: 1 value, 2 name, 3 pair. Position: 1 filename, 2 file
// content, 3 JSON-RPC field. Zero means unknown or not applicable.
// Location and container follow contextCodes. RankScore is for
// selection, not the local model output. Never train on request outcomes.
type fieldSlot struct {
	Index, Occurrence, Flags, Bytes, NormalizedBytes, Layers uint32
	Location, Container, Component, Position                 uint8
	RankScore                                                float32
	Param                                                    [secvec.DimHTTPParamSketchStart]float32
	Window                                                   [8]float32
	Raw                                                      secvec.ContentVector
	Normalized                                               secvec.NormalizedContentVector
	Structure                                                secvec.StructuralVector
	Inner                                                    secvec.InnerVector
	Sequence                                                 secvec.SequenceVector
}

func (e *exporter) prepareSet() error {
	if e.set.size > e.cfg.Limits.MaxRegions {
		return errors.New("set-size exceeds the HTTP region budget")
	}
	if e.set.fixed {
		e.cfg.Selection = ragel.RegionSelection{MaxK: e.set.size}
	}
	return e.w.SetContentMode(secvec.ContentDetailed)
}

func (e *exporter) writeHeader(out io.Writer) error {
	h := setHeader{Width: uint32(e.set.size), PrefixBytes: uint32(binary.Size(httpRow{})), SlotBytes: uint32(binary.Size(fieldSlot{}))}
	if e.track.InnerLanguages != 0 {
		h.Options |= setInner
		h.PrefixBytes += uint32(binary.Size(httpInner{}))
	}
	if e.track.Sequence {
		h.Options |= setSequence
		h.PrefixBytes += uint32(binary.Size(httpSequence{}))
	}
	if e.set.fixed {
		h.Options |= setFixed
	}
	if e.set.footprint {
		h.Options |= setFootprint
		h.SlotBytes += uint32(binary.Size(secvec.FootprintVector{}))
	}
	if e.set.fieldProfile {
		h.Options |= setFieldProfile
		h.SlotBytes += uint32(binary.Size(fieldProfile{}))
	}
	if e.set.markup {
		h.Options |= setMarkup
		h.SlotBytes += uint32(binary.Size(secvec.MarkupVector{}))
	}
	if e.set.sqlRoles {
		h.Options |= setSQLRoles
		h.SlotBytes += uint32(binary.Size(secvec.SQLRoleVector{}))
	}
	if e.set.script {
		h.Options |= setScript
		h.SlotBytes += uint32(binary.Size(secvec.ScriptVector{}))
	}
	if e.set.resource {
		h.Options |= setResource
		h.SlotBytes += uint32(binary.Size(secvec.ResourceVector{}))
	}
	if _, err := io.WriteString(out, "SVSK0001"); err != nil {
		return err
	}
	return binary.Write(out, binary.LittleEndian, h)
}

func contextCodes(t *secvec.HTTPFieldTrace) (loc, container, component, position uint8) {
	switch t.Location {
	case secvec.LocPath:
		loc = 1
	case secvec.LocQuery:
		loc = 2
	case secvec.LocBody:
		loc = 3
	case secvec.LocHeader:
		loc = 4
	case secvec.LocCookie:
		loc = 5
	}
	switch t.Container {
	case "form":
		container = 1
	case "json":
		container = 2
	case "multipart":
		container = 3
	case "rpc":
		container = 4
	case "opaque":
		container = 5
	}
	switch t.Component {
	case "value":
		component = 1
	case "name":
		component = 2
	case "pair":
		component = 3
	}
	switch t.PositionRole {
	case "filename":
		position = 1
	case "file_content":
		position = 2
	case "rpc_field":
		position = 3
	}
	return
}

func (e *exporter) fill(s *fieldSlot, extra *fieldSuffix, j int, v *secvec.HTTPRegion) error {
	if uint(v.Index) >= uint(len(e.trace)) {
		return errors.New("field outside trace")
	}
	t := &e.trace[v.Index]
	c, ok := e.w.RegionContentViews(j)
	if !ok || t.Rank != j+1 || t.Location != v.Location || t.Bytes != c.Raw.Bytes || t.RankScore != v.Rank {
		return errors.New("inconsistent ranked field views")
	}
	s.Index, s.Occurrence = uint32(v.Index), uint32(t.Occurrence)
	s.Bytes, s.NormalizedBytes, s.Layers = uint32(t.Bytes), uint32(c.NormalizedBytes), uint32(t.Layers)
	s.Location, s.Container, s.Component, s.Position = contextCodes(t)
	s.RankScore = v.Rank
	s.Flags = slotPresent
	if v.Identifier {
		s.Flags |= slotIdentifier
	}
	if c.Raw.Scalar {
		s.Flags |= slotScalar
	}
	if c.Normalized[0] > 0 {
		s.Flags |= slotNormalized
	}
	if c.Incomplete {
		s.Flags |= slotIncomplete
	}
	if t.Broken {
		s.Flags |= slotBroken
	}
	if t.Truncated {
		s.Flags |= slotTruncated
	}
	if t.FormPlus {
		s.Flags |= slotFormPlus
	}
	if t.InferredPlus {
		s.Flags |= slotInferredPlus
	}
	if t.Unfolded {
		s.Flags |= slotUnfolded
	}
	copy(s.Param[:], v.Vector[:secvec.DimHTTPParamSketchStart])
	s.Window = v.TrainingWindow()
	s.Raw, s.Normalized = c.Raw.Vector, c.Normalized
	if p, has := e.w.RegionStructure(j); has {
		s.Flags |= slotStructure
		if p.Limited() {
			s.Flags |= slotLimited
		}
		s.Structure, s.Inner, s.Sequence = p.Vector, p.Inner.Vector, p.Sequence
		if e.set.footprint {
			extra.spatial = p.Footprint
		}
		if e.set.fieldProfile {
			extra.profile.Encoding, extra.profile.Vector = uint32(p.FieldEncoding), p.Field
		}
		if e.set.markup {
			extra.markup = p.Markup
		}
		if e.set.sqlRoles {
			extra.sqlRoles = p.SQLRoles
		}
		if e.set.script {
			extra.script = p.Script
		}
		if e.set.resource {
			extra.resource = p.Resources
		}
	}
	return nil
}

func (e *exporter) writeSet(out io.Writer, r secvec.HTTPRegionReport) error {
	n := min(len(r.Fields), e.set.size)
	c := setCounts{
		Selected: uint32(len(r.Fields)), Written: uint32(n),
		Deselected: uint32(r.Deselected), Omitted: uint32(r.Stats.OmittedFields),
		Issues: uint32(r.CoverageIssues()), MaxDeselected: r.MaxDeselected,
	}
	if err := binary.Write(out, binary.LittleEndian, c); err != nil {
		return err
	}
	for j := 0; j < e.set.size; j++ {
		var s fieldSlot
		var extra fieldSuffix
		if j < n {
			if err := e.fill(&s, &extra, j, &r.Fields[j]); err != nil {
				return err
			}
		}
		if err := binary.Write(out, binary.LittleEndian, &s); err != nil {
			return err
		}
		if e.set.footprint {
			if err := binary.Write(out, binary.LittleEndian, &extra.spatial); err != nil {
				return err
			}
		}
		if e.set.fieldProfile {
			if err := binary.Write(out, binary.LittleEndian, &extra.profile); err != nil {
				return err
			}
		}
		if e.set.markup {
			if err := binary.Write(out, binary.LittleEndian, &extra.markup); err != nil {
				return err
			}
		}
		if e.set.sqlRoles {
			if err := binary.Write(out, binary.LittleEndian, &extra.sqlRoles); err != nil {
				return err
			}
		}
		if e.set.script {
			if err := binary.Write(out, binary.LittleEndian, &extra.script); err != nil {
				return err
			}
		}
		if e.set.resource {
			if err := binary.Write(out, binary.LittleEndian, &extra.resource); err != nil {
				return err
			}
		}
	}
	return nil
}
