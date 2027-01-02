package plans

import "github.com/yaklang/minirehs/ragel"

const PartBoundaryLimit = 514

const (
	PartDisposition ragel.Role = iota + 1
	PartContentType
	PartTransfer
	PartMetadata
)

const (
	PartBase64 uint16 = iota + 1
	PartQuotedPrintable
)

type PartMedia uint32

const (
	PartRawJSON PartMedia = 1 << iota
	PartJSON
	PartJSONLines
	PartText
	PartPlain
	PartImage
	PartBinary
	PartPage
	PartNested
	PartUTF
	PartCharset
)

func (m PartMedia) Has(mask PartMedia) bool { return m&mask != 0 }

// Part dispatch uses whole-value anchors for legacy spelling checks and
// the trimmed essence for JSON. All terms share a single MediaReader.
var partMediaPlan = func() *ragel.MediaPlan {
	s := ragel.MediaSpec{Syntax: MediaSyntax()}
	add := func(scope ragel.MediaScope, mode ragel.WordMatch, class PartMedia, terms ...string) {
		for _, word := range terms {
			s.Terms = append(s.Terms, ragel.MediaTerm{ID: ragel.WordID(len(s.Terms) + 1), Text: word, Match: mode, Scope: scope, Class: ragel.Class(class)})
		}
	}
	const whole, essence = ragel.MediaWhole, ragel.MediaEssence
	const contains, prefix, exact, suffix = ragel.WordContains, ragel.WordPrefix, ragel.WordExact, ragel.WordSuffix
	add(whole, contains, PartRawJSON, "json")
	add(essence, exact, PartJSON, "application/json", "text/json", "application/csp-report")
	add(essence, suffix, PartJSON, "+json")
	add(essence, exact, PartJSONLines, "application/x-ndjson", "application/ndjson", "application/x-json-stream")
	add(whole, prefix, PartText, "text/")
	add(whole, prefix, PartPlain, "text/plain")
	add(whole, prefix, PartImage, "image/")
	add(whole, prefix, PartBinary, "application/octet-stream")
	add(whole, exact, PartPage, "application/octet-stream", "text/html")
	add(whole, prefix, PartNested, "multipart/")
	add(whole, contains, PartUTF, "utf-16", "utf-7")
	add(whole, contains, PartCharset, "charset")
	p, err := ragel.CompileMediaPlan(s)
	if err != nil {
		panic(err)
	}
	return p
}()

var partHeaders = func() *ragel.PropertyPlan {
	var s HeaderSchema
	s.Add(PartDisposition, 0, "content-disposition")
	s.Add(PartContentType, 0, "content-type")
	s.Add(PartTransfer, 0, "content-transfer-encoding")
	s.Add(PartMetadata, 0, "content-id", "content-length")
	return s.Compile("", ragel.PropertyMark{Roles: []ragel.Role{PartContentType}, Bytes: "<>'\"\x60${}();|\\", Mask: MarkStatement})
}()

func compileMultipart(parts int, bindings *ragel.LineBindingPlan) *ragel.MultipartPlan {
	p, err := ragel.CompileMultipartPlan(ragel.MultipartSpec{
		Headers: partHeaders, MaxBoundary: PartBoundaryLimit,
		MaxParts: parts, MaxHeaders: 256, Bindings: bindings,
		RecoverOpening: true, RecordSeparators: true,
		Fields: []ragel.MultipartField{
			{Role: PartDisposition, Parameters: MIMEParameters()},
			{Role: PartContentType, Media: partMediaPlan},
			{Role: PartTransfer, Tokens: []string{"base64", "quoted-printable", "binary", "7bit", "8bit"}},
		},
	})
	if err != nil {
		panic(err)
	}
	return p
}

var (
	ownedMultipartPlan    = compileMultipart(64, nil)
	screenMultipartPlan   = compileMultipart(256, nil)
	envelopeMultipartPlan = compileMultipart(256, PartBindings())
)

var plainPartPlan = func() *ragel.MultipartPlan {
	p, err := ragel.CompileMultipartPlan(ragel.MultipartSpec{
		Headers: partHeaders, MaxBoundary: PartBoundaryLimit, MaxParts: 1, MaxHeaders: 2,
		Fields: []ragel.MultipartField{
			{Role: PartDisposition, Parameters: MIMEParameters()},
			{Role: PartContentType, Tokens: []string{"text/plain"}},
		},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

// MultipartBody selects an immutable framing and projection plan.
// Only explicit envelopes subscribe to physical-line identity checks.
func MultipartBody(screen, envelope bool) *ragel.MultipartPlan {
	if !screen {
		return ownedMultipartPlan
	}
	if envelope {
		return envelopeMultipartPlan
	}
	return screenMultipartPlan
}

func PartHeaders() *ragel.PropertyPlan     { return partHeaders }
func SingleTextPart() *ragel.MultipartPlan { return plainPartPlan }
