package secvec

import (
	"errors"

	"github.com/yaklang/minirehs/ragel"
)

// ContentMode controls additional observations. The zero value preserves
// the serving path. Compact and Detailed produce identical classifier
// inputs. Only Detailed collects extended word, script, run and byte
// distribution statistics.
type ContentMode uint8

const (
	ContentOff ContentMode = iota
	ContentCompact
	ContentDetailed
)

// ContentShape identifies overlapping syntactic hints on the raw track.
// For example a token can look like both hexadecimal and an identifier.
// Shapes are never statements about safety, identity or authorization.
type ContentShape uint32

const (
	ShapeNumber ContentShape = 1 << iota
	ShapeIdentifier
	ShapeHex
	ShapeUUID
	ShapeEmail
	ShapeTimestamp
	ShapePath
	ShapeURL
	ShapeJSON
	ShapeToken
	ShapeUnsignedToken
	ShapeBase64
	ShapeOpaque
	ShapeForm
	ShapeTimestampMember
	ShapeQuantityLabel
	ShapeExportedProperties
	ShapeNumberedTitles
	ShapeFacetFilter
	ShapeEntityRecord      // JSON with HTML-quoted keys and restricted scalar values
	ShapeDescriptorLiteral // escaped, bounded declaration in generated source
)

// ContentProfile is a detached, text-free description of one region.
// Compact mode omits script runs, word lengths, local moments, character
// pairs and decoded distributions. Scalar shortcuts only have a shape.
// A mixed name/value region cannot attest to the value by itself.
type ContentProfile struct {
	Vector        ContentVector
	Shape         ContentShape
	Bytes         int
	Mode          ContentMode
	Scalar, Mixed bool
}

func describeContent(e *payloadRulesEngine, sc *ragel.Scratch, limit int, mode ContentMode) ContentProfile {
	return describeContentWithFacts(e, &sc.Stats, sc.Actions(), projectContent(e, sc, limit), mode)
}

func describeContentOutput(e *payloadRulesEngine, out ragel.RegionOutput, st *ragel.StreamStats, limit int, mode ContentMode) ContentProfile {
	return describeContentWithFacts(e, st, out.Actions(), projectContentOutput(e, out, st, limit), mode)
}

func describeContentWithFacts(e *payloadRulesEngine, st *ragel.StreamStats, acts ragel.ActionFacts, vec ContentVector, mode ContentMode) (p ContentProfile) {
	p.Mode = mode
	p.Bytes = st.BytesTotal
	p.Vector = vec
	p.Shape = measureContentShape(&e.flags, st, acts)
	return
}

func measureContentShape(f *payloadFlagIDs, st *ragel.StreamStats, acts ragel.ActionFacts) (shape ContentShape) {
	for j, id := range [...]ragel.FlagID{
		f.morphPureInt, f.morphCleanIdent, f.morphPureHex, f.morphStandardUUID, f.morphCleanEmail, f.morphCleanTimestamp,
		f.cleanSingleSlashPath, f.uriSchemeHTTP, f.morphOuterJSON, f.morphJWTBody, f.morphTrailingDotJWT,
	} {
		if acts.Flag(ragel.TrackRaw, id) {
			shape |= 1 << j
		}
	}
	if acts.Flag(ragel.TrackRaw, f.morphPureFloat) {
		shape |= ShapeNumber
	}
	if acts.Flag(ragel.TrackRaw, f.morphFormKV) {
		shape |= ShapeForm
	}
	if acts.Flag(ragel.TrackRaw, f.clockMember) {
		shape |= ShapeTimestampMember
	}
	if st.ValidUTF8 && acts.Flag(ragel.TrackRaw, f.quantityLabel) {
		shape |= ShapeQuantityLabel
	}
	if acts.Flag(ragel.TrackRaw, f.exportedProps) {
		shape |= ShapeExportedProperties
	}
	if acts.Flag(ragel.TrackRaw, f.numberedTitles) {
		shape |= ShapeNumberedTitles
	}
	if acts.Flag(ragel.TrackRaw, f.facetFilter) {
		shape |= ShapeFacetFilter
	}
	if acts.Flag(ragel.TrackRaw, f.entityRecord) {
		shape |= ShapeEntityRecord
	}
	if acts.Flag(ragel.TrackRaw, f.descriptorLiteral) {
		shape |= ShapeDescriptorLiteral
	}
	if st.BytesTotal >= 16 && st.B64Chars == st.BytesTotal && st.Alphas > 0 && (st.Digits > 0 || st.Freq['='] != 0) {
		shape |= ShapeBase64
	}
	if !st.ValidUTF8 || st.Ctrls > 0 || st.NullBytes > 0 {
		shape |= ShapeOpaque
	}
	return
}

// DetectPayloadWithContent makes the same decision as DetectPayload.
// It calls visit on every contiguous segment including the non-winning
// ones. The offset is a byte offset, not a rune index. The callback runs
// synchronously and receives a value it can safely retain.
func (m *Model) DetectPayloadWithContent(raw []byte, mode ContentMode, visit func(offset int, p ContentProfile)) (PayloadDetection, error) {
	if visit == nil || mode != ContentCompact && mode != ContentDetailed {
		return PayloadDetection{Incomplete: true, Review: true}, errors.New("secvec: content mode and visitor required")
	}
	return m.detectPayload(raw, mode, visit, nil, nil)
}

// DetectPayloadWithViews reports both interpretations of each contiguous
// segment in byte order. The callback sees only numeric data, independent
// of the detector's decision. Compact suffices for both classifiers.
func (m *Model) DetectPayloadWithViews(raw []byte, mode ContentMode, visit func(offset int, p ContentViews)) (PayloadDetection, error) {
	if visit == nil || mode != ContentCompact && mode != ContentDetailed {
		return PayloadDetection{Incomplete: true, Review: true}, errors.New("secvec: content mode and visitor required")
	}
	return m.detectPayload(raw, mode, nil, visit, nil)
}
