package secvec

import "github.com/yaklang/minirehs/ragel"

type trustHeaderKind uint8

const (
	trustHeaderNone trustHeaderKind = iota
	trustHeaderIPChain
	trustHeaderSingleIP
	trustHeaderBypassIP
	trustHeaderForwarded7239
	trustHeaderForwardedHost
	trustHeaderRouteOverride
	trustHeaderMethodOverride
)

var inlineRequestHeaders = func() *ragel.LiteralMask {
	var patterns []string
	for _, version := range []string{"%20http/1.0%20", "%20http/1.1%20"} {
		for _, key := range []string{"host", "content-length", "transfer-encoding", "x-forwarded-for", "authorization"} {
			for _, sep := range []string{":", "%3a"} {
				patterns = append(patterns, version+key+sep)
			}
		}
	}
	return headerAlternatives(patterns...)
}()

var httpStartPlan = func() *ragel.StartPlan {
	p, err := ragel.CompileStartPlan(ragel.StartSpec{
		Methods: []string{"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "CONNECT", "TRACE", "TRACK", "PRI", "DEBUG"},
		Target:  inlineRequestHeaders, TargetSkip: 1, TargetLimit: 512,
	})
	if err != nil {
		panic(err)
	}
	return p
}()

const headerValueBytes = "<>'\"`${}()\\|%@"

// The low four bits are wire occurrences, including parameters. Body
// consumers use the separately anchored essence and subtype classes.
// No media declaration alone authorizes skipping a field.
type httpMedia uint64

const (
	ctMultipart httpMedia = 1 << iota
	ctOctets
	ctBoundary
	ctDashBoundary
	ctMultipartBody
	ctMultipartExact
	ctMultipartParam
	ctMarkdown
	ctRawJSON
	ctRawXML
	ctRawHTML
	ctRawGraphQL
	ctRawDump
	ctRawForm
	ctRawRPC
	ctApplication
	ctJSON
	ctPlainJSON
	ctLines
	ctForm
	ctText
	ctPing
	ctImage
	ctBinary
	ctJSONExact
	ctProto
	ctStream
	ctTextStream
	ctConnect
	ctStreamProto
	ctStreamJSON
	ctFormPrefix
)

var httpMediaPlan = func() *ragel.MediaPlan {
	var s ragel.MediaSpec
	add := func(scope ragel.MediaScope, match ragel.WordMatch, flags httpMedia, words ...string) {
		for _, w := range words {
			s.Terms = append(s.Terms, ragel.MediaTerm{ID: ragel.WordID(len(s.Terms) + 1), Text: w, Match: match, Scope: scope, Class: ragel.Class(flags), Intern: scope == ragel.MediaWhole && match == ragel.WordExact})
		}
	}
	const whole, essence, sub = ragel.MediaWhole, ragel.MediaEssence, ragel.MediaSubtype
	const contains, exact, prefix, suffix = ragel.WordContains, ragel.WordExact, ragel.WordPrefix, ragel.WordSuffix
	add(whole, contains, ctMultipart, "multipart/")
	add(whole, contains, ctOctets, "octet-stream")
	add(whole, contains, ctBoundary, "boundary=")
	add(whole, contains, ctDashBoundary, "boundary=--")
	add(whole, contains, ctMultipartBody, "multipart/form-data", "multipart/mixed", "multipart/related", "multipart/alternative")
	add(essence, exact, ctMarkdown, "text/markdown")
	add(whole, contains, ctRawJSON, "json")
	add(whole, contains, ctRawXML, "xml")
	add(whole, contains, ctRawHTML, "text/html")
	add(whole, contains, ctRawGraphQL, "application/graphql")
	add(whole, contains, ctRawDump, "text/csv", "application/sql")
	add(whole, contains, ctRawForm, "x-www-form-urlencoded")
	add(whole, contains, ctRawRPC, "grpc", "protobuf", "connect+proto")
	add(whole, prefix, ctApplication, "application/")
	add(whole, prefix, ctMultipartParam, "multipart/form-data;")
	add(whole, prefix, ctFormPrefix, "application/x-www-form-urlencoded")
	add(whole, prefix, ctText, "text/plain")
	add(whole, prefix, ctImage, "image/")
	add(whole, exact, ctMultipartExact, "multipart/form-data")
	add(whole, exact, ctBinary, "application/octet-stream")
	add(whole, exact, ctPing, "text/ping")
	add(whole, exact, ctJSONExact, "application/json")
	add(whole, exact, 0, "application/json; charset=utf-8", "application/json;charset=utf-8", "application/x-www-form-urlencoded", "text/html", "text/html; charset=utf-8", "text/plain", "text/plain; charset=utf-8")
	add(essence, exact, ctPlainJSON|ctJSON, "application/json", "text/json")
	add(essence, exact, ctJSON, "application/csp-report")
	add(essence, suffix, ctJSON, "+json")
	add(essence, exact, ctLines, "application/x-ndjson", "application/ndjson", "application/x-json-stream")
	add(essence, exact, ctForm, "application/x-www-form-urlencoded")
	add(sub, exact, ctProto, "proto", "protobuf", "x-protobuf", "vnd.google.protobuf")
	for _, v := range []struct {
		prefix string
		mode   httpMedia
	}{
		{"grpc", ctStream}, {"grpc-web", ctStream}, {"grpc-web-text", ctStream | ctTextStream}, {"connect", ctStream | ctConnect},
	} {
		if v.prefix != "connect" {
			add(sub, exact, v.mode|ctStreamProto, v.prefix)
		}
		add(sub, prefix, v.mode, v.prefix+"+")
		add(sub, exact, ctStreamProto, v.prefix+"+proto")
		add(sub, exact, ctStreamJSON, v.prefix+"+json")
	}
	for _, c := range []byte(headerValueBytes) {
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

// Response attributes never join the request index. The counters describe
// spelling and structure only; no value or identifier leaves the cursor.
var responseCookieFields = func() *ragel.SetCookiePlan {
	p, err := ragel.CompileSetCookiePlan(ragel.SetCookieSpec{
		Attributes: []string{"Secure", "HttpOnly", "SameSite", "Path", "Domain", "Expires", "Max-Age", "Partitioned"},
	})
	if err != nil {
		panic(err)
	}
	return p
}()
