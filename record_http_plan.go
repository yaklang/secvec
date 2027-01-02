package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// The closed file grammar and the more permissive capture grammar bind
// the same wire vocabulary. Acceptance and proof ordering stay here.
const (
	recordHeader ragel.Role = iota + 1
	recordHost
	recordCL
	recordTE
	recordCT
	recordAccept
	recordTrailer
	recordForwardedIP
	recordForwarded
	requestDepth
	requestDestination
	requestVia
)

const (
	recordNoTrailer ragel.Class = 1 << iota
	recordCriticalFold
	recordAuthFold
)

func compileRecordHeaders(capture bool) *ragel.PropertyPlan {
	var s plans.HeaderSchema
	s.Add(recordForwarded, 0, "forwarded")
	s.Add(recordHost, recordCriticalFold, "host")
	s.Add(recordCL, recordCriticalFold, "content-length")
	s.Add(recordTE, recordCriticalFold, "transfer-encoding")
	s.Add(recordCT, recordCriticalFold, "content-type")
	s.Add(recordAccept, 0, "accept")
	s.Add(recordTrailer, 0, "trailer")
	s.Add(recordForwardedIP, 0, "x-forwarded-for", "x_forwarded_for", "x-custom-ip-authorization", "x-originating-ip")
	s.Add(recordHeader, recordAuthFold, "authorization", "proxy-authorization", "cookie")
	s.Add(recordHeader, recordCriticalFold, "x-api-key", "x-http-method-override", "x-method-override", "x-http-method",
		"x-original-url", "x-rewrite-url", "x-forwarded-host")
	s.Add(recordHeader, 0, "te", "x-forwarded-authorization", "x-authorization", "x-transfer-encoding", "transfer-encode",
		"transfer_encoding", "content_length", "x-host", "x-http-host-override", "x-forwarded-server", "x-forwarded-prefix",
		"x-forwarded-uri", "x-http-version", "x-user", "x-override-url", "x-envoy-original-path", "x-envoy-original-url",
		"x-original-method", "connection", "upgrade", "sec-websocket-key", "sec-websocket-version", "http2-settings", "referer",
		"x-oss-referer", "x-request-id", "cache-control", "user-agent", "location", "set-cookie", "content-encoding", "x-real-ip", "x-admin", "x-role")
	// Bind the excerpt vocabulary in the same dispatch table. The
	// closed-file and trailer grammars keep their original key sets.
	if capture {
		s.Add(requestDepth, 0, "depth")
		s.Add(requestDestination, 0, "destination", "x-target")
		s.Add(requestVia, 0, "via")
	}
	for i := range s {
		if isForbiddenTrailerNameBytes([]byte(s[i].Name)) {
			s[i].Class |= recordNoTrailer
		}
	}
	return s.Compile("", ragel.PropertyMark{Roles: []ragel.Role{recordHost}, Bytes: ",@", Mask: plans.MarkHost})
}

var (
	recordHeaders  = compileRecordHeaders(false)
	captureHeaders = compileRecordHeaders(true)
)

const (
	recordTextType ragel.Class = 1 << iota
	recordJSON
	recordForm
	recordHTML
	recordFormData
	recordMultipart
	recordBatch
	recordDash
	recordAnyType
	recordChunked
	recordHasChunked
	recordIdentity
	recordLocalIP
	recordLocalName
	recordJSONEssence
	recordFormEssence
	recordMultipartEssence
)

type recordValueTerm struct {
	class ragel.Class
	match ragel.WordMatch
	text  string
}

func recordValuePlan(terms ...recordValueTerm) *ragel.MediaPlan {
	return compileRecordMedia(terms, nil)
}

func compileRecordMedia(whole, essence []recordValueTerm) *ragel.MediaPlan {
	s := ragel.MediaSpec{Syntax: plans.MediaSyntax()}
	add := func(terms []recordValueTerm, scope ragel.MediaScope) {
		for _, t := range terms {
			s.Terms = append(s.Terms, ragel.MediaTerm{ID: ragel.WordID(len(s.Terms) + 1), Scope: scope, Match: t.match, Text: t.text, Class: t.class})
		}
	}
	add(whole, ragel.MediaWhole)
	add(essence, ragel.MediaEssence)
	p, err := ragel.CompileMediaPlan(s)
	if err != nil {
		panic(err)
	}
	return p
}

const recordBoundaryPrefix = "multipart/form-data; boundary="

var (
	recordTypeTerms = []recordValueTerm{
		{recordTextType, ragel.WordExact, "text/plain"},
		{recordTextType, ragel.WordExact, "text/plain; charset=utf-8"},
		{recordJSON, ragel.WordExact, "application/json"},
		{recordJSON, ragel.WordExact, "application/json; charset=utf-8"},
		{recordJSON, ragel.WordExact, "application/json; charset=gb18030"},
		{recordForm, ragel.WordExact, "application/x-www-form-urlencoded"},
		{recordForm, ragel.WordExact, "application/x-www-form-urlencoded; charset=utf-8"},
		{recordHTML, ragel.WordExact, "text/html"},
		{recordFormData, ragel.WordPrefix, recordBoundaryPrefix},
		{recordMultipart, ragel.WordContains, "multipart/"},
		{recordBatch, ragel.WordContains, "application/http"},
		{recordDash, ragel.WordContains, "boundary=--"},
	}
	recordTransfer = recordValuePlan(
		recordValueTerm{recordChunked, ragel.WordExact, "chunked"},
		recordValueTerm{recordHasChunked, ragel.WordContains, "chunked"},
		recordValueTerm{recordIdentity, ragel.WordExact, "identity"},
	)
	recordAccepts = recordValuePlan(
		recordValueTerm{recordHTML, ragel.WordContains, "text/html"},
		recordValueTerm{recordJSON, ragel.WordContains, "application/json"},
		recordValueTerm{recordAnyType, ragel.WordContains, "*/*"},
	)
	recordForwardedIPs = recordValuePlan(
		recordValueTerm{recordLocalIP, ragel.WordContains, "127.0.0.1"},
		recordValueTerm{recordLocalName, ragel.WordContains, "localhost"},
	)
	recordBoundary = func() *ragel.MIMEPlan {
		p, err := ragel.CompileMIMEPlan(ragel.MIMESpec{Syntax: plans.MediaSyntax(), Keys: []ragel.MIMEKey{{Name: "boundary", Role: plans.MIMEBoundary}}})
		if err != nil {
			panic(err)
		}
		return p
	}()
)

const (
	recordFenceBit = iota
	recordHeaderHostBit
	recordLoopbackBit
	recordTransferBit
	recordLengthBit
	recordDashBit
	requestMultipartBit
)

const (
	recordPathSyntaxBit = iota
	recordPathMatrixBit
	recordQueryArrayBit
	recordBatchPathBit
	requestPathParent
	requestPathParentEnd
	requestPathLeaf
)

// A request excerpt and its capture may project distinct facts from
// the same raw target. Sharing the dictionary lets the cursor step it
// once while the two pre-query spans coincide.
var recordTargetMask = func() *ragel.LiteralMask {
	mask, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
		{Bit: recordPathSyntaxBit, Text: "%ef%bc%8f"},
		{Bit: recordPathSyntaxBit, Text: "/..;/"},
		{Bit: recordPathSyntaxBit, Text: "/.;/"},
		{Bit: recordPathSyntaxBit, Text: "%00"},
		{Bit: recordPathSyntaxBit, Text: "%e2%88%95"},
		{Bit: recordPathSyntaxBit, Text: "..%5c"},
		{Bit: recordPathSyntaxBit, Text: "%5c.."},
		{Bit: recordPathSyntaxBit, Text: "/../"},
		{Bit: recordPathSyntaxBit, Text: "/%2e%2e/"},
		{Bit: recordPathMatrixBit, Text: ";admin=true"},
		{Bit: recordPathMatrixBit, Text: ";admin=1"},
		{Bit: recordPathMatrixBit, Text: ";is_admin=true"},
		{Bit: recordPathMatrixBit, Text: ";role=admin"},
		{Bit: recordPathSyntaxBit, Text: "\x00"},
		{Bit: recordQueryArrayBit, Text: "["},
		{Bit: recordQueryArrayBit, Text: "%5b"},
		{Bit: recordBatchPathBit, Text: "/batch"},
		{Bit: requestPathParent, Text: "/../"}, {Bit: requestPathParent, Text: "..%2f"}, {Bit: requestPathParent, Text: "%2e%2e"},
		{Bit: requestPathParentEnd, Text: "/.."}, {Bit: requestPathLeaf, Text: "/actuator/env"}, {Bit: requestPathLeaf, Text: "/actuator/heapdump"},
	})
	if err != nil {
		panic(err)
	}
	return mask
}()

func compileRecordHTTP(strict bool) *ragel.RecordHTTPPlan {
	// Keep whole-value CT classes distinct from the excerpt's media
	// essence. Each field is reduced by one compiled media machine.
	var essence []recordValueTerm
	if !strict {
		essence = []recordValueTerm{
			{recordFormEssence, ragel.WordExact, "application/x-www-form-urlencoded"},
			{recordJSONEssence, ragel.WordExact, "application/json"},
			{recordJSONEssence, ragel.WordExact, "application/json-patch+json"},
			{recordMultipartEssence, ragel.WordExact, "multipart/form-data"},
		}
	}
	s := ragel.RecordHTTPSpec{Start: plans.Start().Row(false), Alternate: plans.Start().Row(true), Headers: recordHeaders, StrictCRLF: strict,
		Fields: []ragel.RecordHTTPField{
			{Role: recordCL, DecimalLimit: 1 << 24},
			{Role: recordTE, Media: recordTransfer},
			{Role: recordCT, Media: compileRecordMedia(recordTypeTerms, essence), Parameter: recordBoundary},
		}}
	if !strict {
		s.Headers = captureHeaders
		var ps plans.HeaderSchema
		ps.Add(recordHeader, 0, "method", "path", "authority", "scheme", "protocol", "status", "setting", "rst-stream")
		s.Pseudo = ps.Compile("")
		m, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
			{Bit: recordFenceBit, Text: "\x60\x60\x60"}, {Bit: recordFenceBit, Text: "~~~"},
			{Bit: requestMultipartBit, Text: "multipart/form-data"},
			{Bit: recordHeaderHostBit, Text: "\nhost:"}, {Bit: recordLoopbackBit, Text: "127.0.0.1"},
			{Bit: recordTransferBit, Text: "transfer-encoding"}, {Bit: recordLengthBit, Text: "content-length"},
			{Bit: recordDashBit, Text: "boundary=--\r"}, {Bit: recordDashBit, Text: "boundary=--\n"}, {Bit: recordDashBit, Text: "boundary=--\""},
		})
		if err != nil {
			panic(err)
		}
		s.Head = m
		s.Target = recordTargetMask
		token, err := ragel.CompileRecordHTTPToken("host=", "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-")
		if err != nil {
			panic(err)
		}
		s.Fields = append(s.Fields, ragel.RecordHTTPField{Role: recordForwarded, Token: token})
		s.Fields = append(s.Fields, ragel.RecordHTTPField{Role: recordAccept, Media: recordAccepts},
			ragel.RecordHTTPField{Role: recordTrailer, List: recordHeaders},
			ragel.RecordHTTPField{Role: recordForwardedIP, Media: recordForwardedIPs})
	}
	p, err := ragel.CompileRecordHTTPPlan(s)
	if err != nil {
		panic(err)
	}
	if !strict {
		// This legacy spelling has no valid header ID. Its value
		// uses the same projection without relaxing field validity.
		p, err = p.WithRecoveredMedia([]string{"x(fwd)for"}, recordForwardedIPs)
		if err != nil {
			panic(err)
		}
	}
	return p
}

var (
	capturedRecordPlan = compileRecordHTTP(false)
	plainRecordPlan    = compileRecordHTTP(true)
)
