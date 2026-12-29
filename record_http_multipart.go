package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

var plainPartPlan = func() *ragel.MultipartPlan {
	p, err := ragel.CompileMultipartPlan(ragel.MultipartSpec{
		Headers: partHeaders, MaxBoundary: maxMultipartBoundaryBytes, MaxParts: 1, MaxHeaders: 2,
		Fields: []ragel.MultipartField{
			{Role: partDisposition, Parameters: plans.MIMEParameters()},
			{Role: partContentType, Tokens: []string{"text/plain"}},
		},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

// The MIME grammar supplies both wire positions and logical assignments.
// This file excerpt profile accepts only the original canonical layout.
func plainSingleTextMultipart(b, boundary []byte) bool {
	if len(boundary) == 0 || len(b) > 384 {
		return false
	}
	var r ragel.MultipartReader
	if r.Reset(plainPartPlan, 0, boundary, nil) != nil {
		return false
	}
	var part ragel.MultipartPart
	var name, file ragel.MIMEParameter
	var disp, typ ragel.PropertyEvent
	var plain bool
	err := r.Feed(b, true, ragel.MultipartSink{
		Parameter: func(e ragel.MultipartParameter) {
			switch e.Role {
			case plans.MIMEName:
				name = e.MIMEParameter
			case plans.MIMEFilename:
				file = e.MIMEParameter
			}
		},
		Header: func(e ragel.MultipartHeader) {
			if e.Folded || !e.Valid || e.Status != 0 || e.Next-e.End != 2 {
				return
			}
			switch e.Role {
			case partDisposition:
				if e.Parameters.Assignments == 2 {
					disp = e.PropertyEvent
				}
			case partContentType:
				typ, plain = e.PropertyEvent, e.Token == 1
			}
		},
		Part: func(e ragel.MultipartPart) { part = e },
	})
	f := r.Facts()
	if err != nil || f.Status != 0 || f.First != 0 || !f.Closed || f.CloseEnd != len(b) ||
		f.Parts != 1 || part.Headers != 2 || !part.HasBody || !part.Closed ||
		part.Start != len(boundary)+4 || b[part.Start-2] != '\r' || part.BoundaryStart-part.End != 2 ||
		part.Next-part.BoundaryStart != len(boundary)+6 || string(b[len(b)-2:]) != "\r\n" {
		return false
	}
	if disp.Start != part.Start || typ.Start != disp.Next || !plain ||
		typ.ValueStart != typ.Delimiter+2 || b[typ.Delimiter+1] != ' ' || typ.ValueEnd != typ.End ||
		part.BodyStart != typ.Next+2 {
		return false
	}
	if name.Quote != '"' || file.Quote != '"' || name.Escaped || file.Escaped ||
		name.ValueStart < disp.Start || name.ValueEnd >= file.ValueStart || file.ValueEnd+1 != disp.End ||
		string(b[disp.Start:name.ValueStart]) != "Content-Disposition: form-data; name=\"" ||
		string(b[name.ValueEnd:file.ValueStart]) != "\"; filename=\"" ||
		httpExcerptSensitiveKey(b[name.ValueStart:name.ValueEnd]) {
		return false
	}
	fn := b[file.ValueStart:file.ValueEnd]
	return len(fn) > 4 && string(fn[len(fn)-4:]) == ".txt" && plainASCIITokenRange(fn[:len(fn)-4], 1, 32, false) &&
		plainSingleLineText(b[part.BodyStart:part.End])
}
