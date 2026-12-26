package secvec

import "github.com/yaklang/minirehs/ragel"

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
)

const (
	recordNoTrailer ragel.Class = 1 << iota
	recordCriticalFold
	recordAuthFold
)

var recordHeaders = func() *ragel.HeaderPlan {
	var s headerSchema
	s.add(recordForwarded, 0, "forwarded")
	s.add(recordHost, recordCriticalFold, "host")
	s.add(recordCL, recordCriticalFold, "content-length")
	s.add(recordTE, recordCriticalFold, "transfer-encoding")
	s.add(recordCT, recordCriticalFold, "content-type")
	s.add(recordAccept, 0, "accept")
	s.add(recordTrailer, 0, "trailer")
	s.add(recordForwardedIP, 0, "x-forwarded-for", "x_forwarded_for", "x-custom-ip-authorization", "x-originating-ip")
	s.add(recordHeader, recordAuthFold, "authorization", "proxy-authorization", "cookie")
	s.add(recordHeader, recordCriticalFold, "x-api-key", "x-http-method-override", "x-method-override", "x-http-method",
		"x-original-url", "x-rewrite-url", "x-forwarded-host")
	s.add(recordHeader, 0, "te", "x-forwarded-authorization", "x-authorization", "x-transfer-encoding", "transfer-encode",
		"transfer_encoding", "content_length", "x-host", "x-http-host-override", "x-forwarded-server", "x-forwarded-prefix",
		"x-forwarded-uri", "x-http-version", "x-user", "x-override-url", "x-envoy-original-path", "x-envoy-original-url",
		"x-original-method", "connection", "upgrade", "sec-websocket-key", "sec-websocket-version", "http2-settings", "referer",
		"x-oss-referer", "x-request-id", "cache-control", "user-agent", "location", "set-cookie", "content-encoding", "x-real-ip", "x-admin", "x-role")
	for i := range s {
		if isForbiddenTrailerNameBytes([]byte(s[i].Name)) {
			s[i].Class |= recordNoTrailer
		}
	}
	return s.compile("", ragel.HeaderMark{Roles: []ragel.Role{recordHost}, Bytes: ",@", Mask: markHost})
}()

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
)

type recordValueTerm struct {
	class ragel.Class
	match ragel.WordMatch
	text  string
}

func recordValuePlan(terms ...recordValueTerm) *ragel.MediaPlan {
	var s ragel.MediaSpec
	for i, t := range terms {
		s.Terms = append(s.Terms, ragel.MediaTerm{ID: ragel.WordID(i + 1), Scope: ragel.MediaWhole, Match: t.match, Text: t.text, Class: t.class})
	}
	p, err := ragel.CompileMediaPlan(s)
	if err != nil {
		panic(err)
	}
	return p
}

const recordBoundaryPrefix = "multipart/form-data; boundary="

var (
	recordTypes = recordValuePlan(
		recordValueTerm{recordTextType, ragel.WordExact, "text/plain"},
		recordValueTerm{recordTextType, ragel.WordExact, "text/plain; charset=utf-8"},
		recordValueTerm{recordJSON, ragel.WordExact, "application/json"},
		recordValueTerm{recordJSON, ragel.WordExact, "application/json; charset=utf-8"},
		recordValueTerm{recordJSON, ragel.WordExact, "application/json; charset=gb18030"},
		recordValueTerm{recordForm, ragel.WordExact, "application/x-www-form-urlencoded"},
		recordValueTerm{recordForm, ragel.WordExact, "application/x-www-form-urlencoded; charset=utf-8"},
		recordValueTerm{recordHTML, ragel.WordExact, "text/html"},
		recordValueTerm{recordFormData, ragel.WordPrefix, recordBoundaryPrefix},
		recordValueTerm{recordMultipart, ragel.WordContains, "multipart/"},
		recordValueTerm{recordBatch, ragel.WordContains, "application/http"},
		recordValueTerm{recordDash, ragel.WordContains, "boundary=--"},
	)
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
		p, err := ragel.CompileMIMEPlan(ragel.MIMESpec{Keys: []ragel.MIMEKey{{Name: "boundary", Role: mimeBoundary}}})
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
)

const (
	recordPathSyntaxBit = iota
	recordPathMatrixBit
	recordQueryArrayBit
	recordBatchPathBit
)

func compileRecordHTTP(strict bool) *ragel.RecordHTTPPlan {
	s := ragel.RecordHTTPSpec{Start: httpStartPlan, Headers: recordHeaders, StrictCRLF: strict,
		Fields: []ragel.RecordHTTPField{
			{Role: recordCL, DecimalLimit: 1 << 24},
			{Role: recordTE, Media: recordTransfer},
			{Role: recordCT, Media: recordTypes, Parameter: recordBoundary},
		}}
	if !strict {
		var ps headerSchema
		ps.add(recordHeader, 0, "method", "path", "authority", "scheme", "protocol", "status", "setting", "rst-stream")
		s.Pseudo = ps.compile("")
		m, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
			{Bit: recordFenceBit, Text: "\x60\x60\x60"}, {Bit: recordFenceBit, Text: "~~~"},
			{Bit: recordHeaderHostBit, Text: "\nhost:"}, {Bit: recordLoopbackBit, Text: "127.0.0.1"},
			{Bit: recordTransferBit, Text: "transfer-encoding"}, {Bit: recordLengthBit, Text: "content-length"},
			{Bit: recordDashBit, Text: "boundary=--\r"}, {Bit: recordDashBit, Text: "boundary=--\n"}, {Bit: recordDashBit, Text: "boundary=--\""},
		})
		if err != nil {
			panic(err)
		}
		s.Head = m
		s.Target, err = ragel.CompileLiteralMask([]ragel.LiteralBit{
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
		})
		if err != nil {
			panic(err)
		}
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
	return p
}

var (
	capturedRecordPlan = compileRecordHTTP(false)
	plainRecordPlan    = compileRecordHTTP(true)
)
