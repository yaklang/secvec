package plans

import "github.com/yaklang/minirehs/ragel"

type TrustHeaderKind uint8

const (
	TrustHeaderNone TrustHeaderKind = iota
	TrustHeaderIPChain
	TrustHeaderSingleIP
	TrustHeaderBypassIP
	TrustHeaderForwarded7239
	TrustHeaderForwardedHost
	TrustHeaderRouteOverride
	TrustHeaderMethodOverride
)

const HeaderValueBytes = "<>'\"`${}()\\|%@"

// The low four bits are wire occurrences, including parameters. Body
// consumers use the separately anchored essence and subtype classes.
// No media declaration alone authorizes skipping a field.
const (
	CTMultipart = 1 << iota
	CTOctets
	CTBoundary
	CTDashBoundary
	CTMultipartBody
	CTMultipartExact
	CTMultipartParam
	CTMarkdown
	CTRawJSON
	CTRawXML
	CTRawHTML
	CTRawGraphQL
	CTRawDump
	CTRawForm
	CTRawRPC
	CTApplication
	CTJSON
	CTPlainJSON
	CTLines
	CTForm
	CTText
	CTPing
	CTImage
	CTBinary
	CTJSONExact
	CTProto
	CTStream
	CTTextStream
	CTConnect
	CTStreamProto
	CTStreamJSON
	CTFormPrefix
)

var media = func() *ragel.MediaPlan {
	s := ragel.MediaSpec{Syntax: MediaSyntax()}
	add := func(scope ragel.MediaScope, match ragel.WordMatch, flags ragel.Class, words ...string) {
		for _, w := range words {
			s.Terms = append(s.Terms, ragel.MediaTerm{ID: ragel.WordID(len(s.Terms) + 1), Text: w, Match: match, Scope: scope, Class: flags, Intern: scope == ragel.MediaWhole && match == ragel.WordExact})
		}
	}
	const whole, essence, sub = ragel.MediaWhole, ragel.MediaEssence, ragel.MediaSubtype
	const contains, exact, prefix, suffix = ragel.WordContains, ragel.WordExact, ragel.WordPrefix, ragel.WordSuffix
	add(whole, contains, CTMultipart, "multipart/")
	add(whole, contains, CTOctets, "octet-stream")
	add(whole, contains, CTBoundary, "boundary=")
	add(whole, contains, CTDashBoundary, "boundary=--")
	add(whole, contains, CTMultipartBody, "multipart/form-data", "multipart/mixed", "multipart/related", "multipart/alternative")
	add(essence, exact, CTMarkdown, "text/markdown")
	add(whole, contains, CTRawJSON, "json")
	add(whole, contains, CTRawXML, "xml")
	add(whole, contains, CTRawHTML, "text/html")
	add(whole, contains, CTRawGraphQL, "application/graphql")
	add(whole, contains, CTRawDump, "text/csv", "application/sql")
	add(whole, contains, CTRawForm, "x-www-form-urlencoded")
	add(whole, contains, CTRawRPC, "grpc", "protobuf", "connect+proto")
	add(whole, prefix, CTApplication, "application/")
	add(whole, prefix, CTMultipartParam, "multipart/form-data;")
	add(whole, prefix, CTFormPrefix, "application/x-www-form-urlencoded")
	add(whole, prefix, CTText, "text/plain")
	add(whole, prefix, CTImage, "image/")
	add(whole, exact, CTMultipartExact, "multipart/form-data")
	add(whole, exact, CTBinary, "application/octet-stream")
	add(whole, exact, CTPing, "text/ping")
	add(whole, exact, CTJSONExact, "application/json")
	add(whole, exact, 0, "application/json; charset=utf-8", "application/json;charset=utf-8", "application/x-www-form-urlencoded", "text/html", "text/html; charset=utf-8", "text/plain", "text/plain; charset=utf-8")
	add(essence, exact, CTPlainJSON|CTJSON, "application/json", "text/json")
	add(essence, exact, CTJSON, "application/csp-report")
	add(essence, suffix, CTJSON, "+json")
	add(essence, exact, CTLines, "application/x-ndjson", "application/ndjson", "application/x-json-stream")
	add(essence, exact, CTForm, "application/x-www-form-urlencoded")
	add(sub, exact, CTProto, "proto", "protobuf", "x-protobuf", "vnd.google.protobuf")
	for _, v := range []struct {
		prefix string
		mode   ragel.Class
	}{
		{"grpc", CTStream}, {"grpc-web", CTStream}, {"grpc-web-text", CTStream | CTTextStream}, {"connect", CTStream | CTConnect},
	} {
		if v.prefix != "connect" {
			add(sub, exact, v.mode|CTStreamProto, v.prefix)
		}
		add(sub, prefix, v.mode, v.prefix+"+")
		add(sub, exact, CTStreamProto, v.prefix+"+proto")
		add(sub, exact, CTStreamJSON, v.prefix+"+json")
	}
	for _, c := range []byte(HeaderValueBytes) {
		s.Tags[c] |= 1
	}
	for _, c := range []byte("\v\f\r\n") {
		s.Tags[c] |= 2
	}
	p, err := ragel.CompileMediaPlan(s)
	if err != nil {
		panic(err)
	}
	return p
}()

// response attributes never join the request index. The counters describe
// spelling and structure only; no value or identifier leaves the cursor.
var attributeWords = []string{"secure", "httponly", "samesite", "path", "domain", "expires", "max-age", "partitioned"}
var attributeSeries = series(ragel.SeriesRule{ID: SeriesAttribute, Kind: ragel.SeriesWords, Trim: " \t", Words: seriesWords(attributeWords...)})
var responseCookieFields = func() *ragel.ParameterPlan {
	p, err := ragel.CompileParameters(ragel.ListSyntax{Separator: ';', Assign: '=', Quote: '"', NameBytes: fieldNameBytes, Trim: " \t"}, attributeWords, true)
	if err != nil {
		panic(err)
	}
	return p
}()

func Media() *ragel.MediaPlan { return media }
