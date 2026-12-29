package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

const (
	partDisposition ragel.Role = iota + 1
	partContentType
	partTransfer
	partMetadata
)

const (
	partBase64 uint16 = iota + 1
	partQuotedPrintable
)

type partMedia uint32

const (
	partRawJSON partMedia = 1 << iota
	partJSON
	partJSONLines
	partText
	partPlain
	partImage
	partBinary
	partPage
	partNested
	partUTF
	partCharset
)

func (m partMedia) has(mask partMedia) bool { return m&mask != 0 }

// Part dispatch uses whole-value anchors for legacy spelling checks and
// the trimmed essence for JSON. All terms share a single MediaReader.
var partMediaPlan = func() *ragel.MediaPlan {
	s := ragel.MediaSpec{Syntax: plans.MediaSyntax()}
	add := func(scope ragel.MediaScope, mode ragel.WordMatch, class partMedia, terms ...string) {
		for _, word := range terms {
			s.Terms = append(s.Terms, ragel.MediaTerm{ID: ragel.WordID(len(s.Terms) + 1), Text: word, Match: mode, Scope: scope, Class: ragel.Class(class)})
		}
	}
	const whole, essence = ragel.MediaWhole, ragel.MediaEssence
	const contains, prefix, exact, suffix = ragel.WordContains, ragel.WordPrefix, ragel.WordExact, ragel.WordSuffix
	add(whole, contains, partRawJSON, "json")
	add(essence, exact, partJSON, "application/json", "text/json", "application/csp-report")
	add(essence, suffix, partJSON, "+json")
	add(essence, exact, partJSONLines, "application/x-ndjson", "application/ndjson", "application/x-json-stream")
	add(whole, prefix, partText, "text/")
	add(whole, prefix, partPlain, "text/plain")
	add(whole, prefix, partImage, "image/")
	add(whole, prefix, partBinary, "application/octet-stream")
	add(whole, exact, partPage, "application/octet-stream", "text/html")
	add(whole, prefix, partNested, "multipart/")
	add(whole, contains, partUTF, "utf-16", "utf-7")
	add(whole, contains, partCharset, "charset")
	p, err := ragel.CompileMediaPlan(s)
	if err != nil {
		panic(err)
	}
	return p
}()

var partHeaders = func() *ragel.PropertyPlan {
	var s plans.HeaderSchema
	s.Add(partDisposition, 0, "content-disposition")
	s.Add(partContentType, 0, "content-type")
	s.Add(partTransfer, 0, "content-transfer-encoding")
	s.Add(partMetadata, 0, "content-id", "content-length")
	return s.Compile("", ragel.PropertyMark{Roles: []ragel.Role{partContentType}, Bytes: "<>'\"\x60${}();|\\", Mask: plans.MarkStatement})
}()

func compileMultipart(parts int) *ragel.MultipartPlan {
	p, err := ragel.CompileMultipartPlan(ragel.MultipartSpec{
		Headers: partHeaders, MaxBoundary: maxMultipartBoundaryBytes,
		MaxParts: parts, MaxHeaders: 256,
		RecoverOpening: true, RecordSeparators: true,
		Fields: []ragel.MultipartField{
			{Role: partDisposition, Parameters: plans.MIMEParameters()},
			{Role: partContentType, Media: partMediaPlan},
			{Role: partTransfer, Tokens: []string{"base64", "quoted-printable", "binary", "7bit", "8bit"}},
		},
	})
	if err != nil {
		panic(err)
	}
	return p
}

var (
	ownedMultipartPlan  = compileMultipart(64)
	screenMultipartPlan = compileMultipart(256)
)

type partProjection struct {
	disp     plans.MIMEParams
	ct, cte  []byte
	media    partMedia
	transfer uint16
	// The first marked value has inline storage. Only repeated marked
	// headers need a bounded list, in the same order as the wire.
	marked                         []byte
	more                           [][]byte
	disposition, folded, malformed bool
}

type partPending struct {
	afterLF *partProjection
	head    partProjection
	params  plans.MIMEParams
}

type partDeferred struct {
	part ragel.MultipartPart
	head partProjection
}

// The second declared boundary may close first. Defer its projections,
// never a second pass over the body, to retain primary-first slot order.
type multipartProjection struct {
	pb           *httpParamBatch
	body         []byte
	sketch       httpTokenSketch
	limit, added int
	requireName  bool
	pending      [2]partPending
	secondary    []partDeferred
}

func (m *multipartProjection) value(v ragel.GrammarSpan, derived []byte) []byte {
	if derived == nil {
		return m.body[v.RawStart:v.RawEnd]
	}
	return append(m.pb.decodeSpace(len(derived)), derived...)
}

func (m *multipartProjection) admit(ragel.MultipartScope) bool {
	return m.added < m.limit
}

func (m *multipartProjection) parameter(e ragel.MultipartParameter) {
	if m.added >= m.limit || e.Role == 0 {
		return
	}
	m.pending[e.View].params.Project(&e.MIMEParameter, m.value(e.Value, e.Unfolded))
}

func (m *multipartProjection) header(e ragel.MultipartHeader) {
	if m.added >= m.limit {
		return
	}
	slot := &m.pending[e.View]
	h := &slot.head
	if e.Status&ragel.Pending != 0 {
		// Plain text after an LF separator needs no provisional
		// storage. A later CRLF separator carries its own issue.
		if !e.Folded && e.Role == 0 {
			return
		}
		if slot.afterLF == nil {
			copyOfHead := slot.head
			slot.afterLF = &copyOfHead
		}
		h = slot.afterLF
	}
	h.folded = h.folded || e.Folded
	if !e.Valid {
		h.malformed = true
		return
	}
	switch e.Role {
	case partDisposition:
		h.malformed = h.malformed || h.disposition || e.Parameters.Status != 0
		h.disp, h.disposition = slot.params, true
		slot.params = plans.MIMEParams{}
	case partContentType:
		h.malformed = h.malformed || h.ct != nil
		h.ct = m.value(e.Value, e.Unfolded)
		h.media = partMedia(e.Media.Classes)
		if e.Media.NonASCII && h.media.has(partRawJSON) {
			// Preserve the imported-record API's Unicode space semantics.
			h.media &^= partJSON | partJSONLines
			if ok, mode := jsonMedia(ragel.FoldUnicodeLowerBytes(h.ct)); ok {
				if mode == jsonLines {
					h.media |= partJSONLines
				} else {
					h.media |= partJSON
				}
			}
		}
		if e.ValueTags&plans.MarkStatement != 0 {
			if h.marked == nil {
				h.marked = h.ct
			} else if len(h.more) < m.limit-1 {
				h.more = append(h.more, h.ct)
			}
		}
	case partTransfer:
		h.malformed = h.malformed || h.cte != nil
		h.cte = m.value(e.Value, e.Unfolded)
		h.transfer = e.Token
	}
}

func (m *multipartProjection) part(e ragel.MultipartPart) {
	slot := &m.pending[e.View]
	if e.AcceptPending && slot.afterLF != nil {
		slot.head = *slot.afterLF
	}
	if e.View == 0 {
		m.commit(e, &slot.head)
	} else if m.added < m.limit {
		m.secondary = append(m.secondary, partDeferred{part: e, head: slot.head})
	}
	*slot = partPending{}
}

func (m *multipartProjection) commit(e ragel.MultipartPart, h *partProjection) {
	if m.added >= m.limit {
		m.pb.stats.mark(HTTPFieldLimit)
		return
	}
	if e.Truncated {
		m.pb.stats.mark(HTTPMultipartFraming)
	}
	if e.Start == e.End {
		m.pb.multipartIssue()
		return
	}
	if !e.HasBody || e.RecoveredSeparator || h.folded || h.malformed {
		m.pb.multipartIssue()
	}
	m.added += m.pb.addMIMEPart(m.body[e.BodyStart:e.End], h, &m.sketch, e.Part, m.limit-m.added, m.requireName)
}

func (m *multipartProjection) finish(f ragel.MultipartFacts, primary bool) bool {
	if !f.Opened {
		if primary {
			m.pb.multipartIssue()
		}
		return false
	}
	if f.RecoveredOpening {
		m.pb.multipartIssue()
	}
	if f.PartsLimited || f.HeadersLimited {
		m.pb.stats.mark(HTTPFieldLimit)
	}
	if !f.Closed && !f.PartsLimited {
		m.pb.stats.mark(HTTPMultipartFraming)
	}
	return f.Parts > 0 && m.limit > 0
}

func dissectMultipartBody2x(body, rawCT []byte, pb *httpParamBatch, sketch *httpTokenSketch, limit int) (int, bool) {
	params := plans.ParseMIMEParams(rawCT)
	if params.Malformed {
		pb.multipartIssue()
	}
	plan := ownedMultipartPlan
	if pb.regions != nil && pb.regions.screen {
		plan = screenMultipartPlan
	}
	if pb.multipartReader == nil {
		pb.multipartReader = new(ragel.MultipartReader)
	}
	r := pb.multipartReader
	if err := r.Reset(plan, 0, params.Boundary, params.AltBoundary); err != nil {
		pb.multipartIssue()
		return 0, false
	}
	m := multipartProjection{pb: pb, body: body, limit: limit, requireName: !params.UnnamedParts}
	// A staged part may persist until the alternate lane closes.
	// Keep the tiny wire accumulator local to this message. Capturing
	// the caller's address would force a heap escape on every request.
	if pb.regions == nil && sketch != nil {
		m.sketch = *sketch
		defer func() { *sketch = m.sketch }()
	}
	slotStart := len(pb.slots)
	if err := r.Feed(body, true, ragel.MultipartSink{Admit: m.admit, Parameter: m.parameter, Header: m.header, Part: m.part}); err != nil {
		pb.multipartIssue()
		return m.added, m.added > 0
	}
	ok := m.finish(r.Facts(), true)
	if alt, has := r.Alternate(); has && m.added < limit {
		for i := range m.secondary {
			if m.added >= limit {
				alt.PartsLimited = true
				break
			}
			d := &m.secondary[i]
			m.commit(d.part, &d.head)
		}
		altOK := m.finish(alt, false)
		ok = ok || altOK
		if altOK && pb.regions != nil && pb.regions.screen && pb.regions.members.proof.family == "" && len(pb.slots) > slotStart {
			pb.regions.members = memberObservation{proof: scalarProof{ClassFileUpload, "dual_boundary_conflict"}, slot: slotStart}
		}
	}
	return m.added, ok
}
