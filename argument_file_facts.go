package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

var (
	documentMemberPlan = func() *ragel.JSONContainerPlan {
		p, err := vecplan.DocumentMemberRoles(plans.JSONRecords(plans.JSONSingle, true, false))
		if err != nil {
			panic(err)
		}
		return p
	}()
	documentRowForms = func() *ragel.ASCIIClassifier {
		p, err := vecplan.DocumentStartForms()
		if err != nil {
			panic(err)
		}
		return p
	}()
	documentTextPart = func() *ragel.MultipartPlan {
		spelling, err := vecplan.DocumentFileName()
		if err != nil {
			panic(err)
		}
		p, err := plans.SingleTextPart().WithParameterSpelling(plans.PartDisposition, plans.MIMEFilename, spelling)
		if err != nil {
			panic(err)
		}
		return p
	}()
)

// HTTPDocumentFacts is detached from the frame and the borrowed header
// ledger. Kind characterizes a closed document only, never transport safety.
type HTTPDocumentFacts struct {
	Start                          uint64
	Body, Boundary                 HTTPFieldSpan
	subscription                   documentBodyPlan
	Media                          ragel.Class
	Status                         ragel.GrammarStatus
	host, location, framed, closed bool
}

func (f HTTPDocumentFacts) Kind() string {
	if !f.closed {
		return ""
	}
	switch f.Start {
	case vecplan.FileRetrieval, vecplan.FileSubmission:
		if f.host {
			return "request"
		}
	case vecplan.FileRedirect:
		if f.location {
			return "redirect"
		}
	case vecplan.FileNoContent:
		return "response"
	case vecplan.FileResponse:
		if f.Media&recordHTML != 0 {
			return "html_response"
		}
		return "response"
	}
	return ""
}

type documentBodyPlan uint8

const (
	documentNone documentBodyPlan = iota
	documentChunks
	documentMultipart
	documentJSON
	documentFields
)

// ProjectHTTPDocument selects a single body subscription from the
// committed row, lines and original message width. Header ID resolution
// addresses only the immutable plan dictionary. No header is retained.
func ProjectHTTPDocument(start uint64, head ragel.RecordHTTPFacts, lines []ragel.RecordHTTPLine, width int) (f HTTPDocumentFacts) {
	f.Start = start
	f.Status = head.Status
	if head.Lines < 0 || head.Lines > len(lines) || f.Start == 0 || f.Status&^(ragel.Invalid|ragel.Recovered) != 0 || !head.Separated || head.BareBreak || head.BodyStart < 0 || head.BodyStart > width {
		return
	}
	f.Body = HTTPFieldSpan{Start: head.BodyStart, End: width}
	bodySize := width - head.BodyStart
	var param ragel.RecordHTTPParameter
	var chunked, hasMedia bool
	var prev ragel.Class
	var folds ragel.GrammarStatus
	for i := range lines[:head.Lines] {
		h := &lines[i]
		if h.Control || !h.Terminated {
			return
		}
		if h.Continuation {
			if i == 0 || h.HasNUL || h.Delimiter >= 0 || prev&(recordCriticalFold|recordAuthFold) != 0 {
				return
			}
			folds |= h.Status
			continue
		}
		if h.Status != 0 || !h.Valid || !h.SimpleName || h.ValueStart >= h.ValueEnd || h.ValueEnd != h.End {
			return
		}
		prev = h.Class
		switch h.Role {
		case recordHost:
			if f.host || h.ValueTags&plans.MarkHost != 0 {
				return
			}
			f.host = true
		case recordCT:
			if hasMedia || h.ValueClass == 0 {
				return
			}
			hasMedia = true
			f.Media, param = h.ValueClass, h.Parameter
		case recordCL:
			if f.framed || !h.Numeric || h.Decimal != bodySize {
				return
			}
			f.framed = true
		case recordTE:
			if f.framed || h.ValueClass&recordChunked == 0 {
				return
			}
			f.framed, chunked = true, true
		default:
			if recordHeaders.Name(h.ID) == "location" {
				if f.location {
					return
				}
				f.location = true
			}
		}
	}
	if folds != head.Status {
		return
	}
	if f.Start&(vecplan.FileRetrieval|vecplan.FileRedirect|vecplan.FileNoContent) != 0 {
		f.closed = bodySize == 0 && !chunked
		return
	}
	if bodySize == 0 {
		return
	}

	if chunked {
		f.subscription = documentChunks
		return
	}
	if f.Media&recordFormData != 0 {
		if param.Role != plans.MIMEBoundary || param.Space || param.Status != 0 || param.ValueStart < 0 || param.ValueEnd > head.BodyStart || param.ValueStart >= param.ValueEnd {
			return
		}
		f.Boundary = HTTPFieldSpan{Start: param.ValueStart, End: param.ValueEnd}
		f.subscription = documentMultipart
		return
	}
	if f.Start == vecplan.FileSubmission && !f.framed {
		return
	}
	switch {
	case f.Media&recordJSON != 0:
		f.subscription = documentJSON
	case f.Media&recordForm != 0:
		f.subscription = documentFields
	case f.Media&(recordTextType|recordHTML) != 0:
		f.closed = true
	}
	return
}

func (f *HTTPDocumentFacts) commitChunks(c ragel.RecordChunkFacts) {
	f.Status |= c.Status
	f.closed = f.subscription == documentChunks && c.Status == 0 && c.Complete && c.Next == f.Body.End-f.Body.Start && c.Trailers == 0 && !c.ZeroExtension && c.Decoded > 0
	f.subscription = documentNone
}

// A quoted value has no authority role. A key with unknown or transformed
// spelling cannot establish that the record is ordinary. Keep the decision
// local to the current document even when an inner container closes.
type documentMemberFacts struct {
	events, end         int
	restricted, unknown bool
}

func (m *documentMemberFacts) observe(e ragel.JSONEvent, key ragel.JSONString, spelling ragel.SpellingFacts) {
	m.unknown = m.unknown || e.Start < m.end || e.End <= e.Start
	m.events++
	m.end = e.End
	if e.Kind != ragel.JSONKey {
		return
	}
	m.unknown = m.unknown || !spelling.Present || !key.Closed || key.Status != 0
	m.restricted = m.restricted || key.Escaped || key.Name.Exact || spelling.Forms&vecplan.AuthorityKey != 0
}

func (f *HTTPDocumentFacts) commitJSON(m documentMemberFacts, s ragel.JSONSummary, mismatch ragel.JSONCloseMismatch, n int) {
	f.Status |= s.Status
	delivered := !m.unknown && m.events == s.Events && s.Dropped == 0 && m.end <= n
	if !delivered {
		f.Status |= ragel.Partial
	}
	// Header continuations have already passed the role-specific checks.
	// Keep their status separate from the body's own completion proof.
	f.closed = f.subscription == documentJSON && delivered && !m.restricted && s.Complete && !s.Broken &&
		!s.SyntaxError && s.Status == 0 && mismatch.Found == 0 && n == f.Body.End-f.Body.Start
	f.subscription = documentNone
}

func (f *HTTPDocumentFacts) commitForm(c *argumentCollection) {
	f.closed = f.subscription == documentFields && c != nil && c.committed && c.size+c.record.leading+c.record.trailingBytes == f.Body.End-f.Body.Start && c.record.n > 0 && !c.record.invalid && !c.record.overflow && c.record.plain(uint64(c.record.tokens))
	f.subscription = documentNone
}

type documentPartFacts struct {
	file, name, plain, closed, invalid bool
	start, tail                        int
}

func (v *documentPartFacts) header(role ragel.Role, token uint16, folded bool, status ragel.GrammarStatus) {
	v.invalid = v.invalid || folded || status != 0
	if role == plans.PartContentType {
		v.invalid = v.invalid || v.plain
		v.plain = token != 0
	}
}
func (v *documentPartFacts) parameter(p ragel.MIMEParameter) {
	v.invalid = v.invalid || p.Duplicate || p.Escaped || p.Status != 0
	switch p.Role {
	case plans.MIMEFilename:
		v.file = p.Spelling.Forms != 0
	case plans.MIMEName:
		v.name = p.ValueEnd > p.ValueStart
	}
}
func (v *documentPartFacts) part(p ragel.MultipartPart) {
	v.closed = p.Closed && !p.Truncated && p.HasBody && p.End > p.BodyStart && p.Status == 0
	v.start, v.tail = p.Start, p.Next-p.BoundaryStart
}
func (f *HTTPDocumentFacts) commitMultipart(p documentPartFacts, m ragel.MultipartFacts, canonical bool) {
	f.Status |= m.Status
	n := f.Boundary.End - f.Boundary.Start
	f.closed = f.subscription == documentMultipart && canonical && !p.invalid && p.closed && p.name && p.file && p.plain && p.start == n+4 && p.tail == n+6 && m.Status == 0 && m.Parts == 1 && m.Opened && m.Closed && m.First == 0 && m.CloseEnd == f.Body.End-f.Body.Start
	f.subscription = documentNone
}
