package secvec

import "github.com/yaklang/minirehs/ragel"

// Roles choose the consumer. Trust classification and the legacy
// projection are independent properties of the same wire name.
const (
	hdrParameter ragel.Role = 1 + iota
	hdrHost
	hdrContentType
	hdrRPC
	hdrConnect
	hdrContentEncoding
	hdrSignature
	hdrUserAgent
	hdrAcceptLanguage
	hdrFetchMode
	hdrBrowser
	hdrAuth
	hdrAPIKey
	hdrToken
	hdrCookie
	hdrContentLength
	hdrTransferEncoding
	hdrReferer
	hdrOrigin
	hdrProxyAuth
	hdrForwardedAuth
	hdrAccept
	hdrTE
	hdrTrailer
	hdrConnection
	hdrUpgrade
	hdrWebSocketKey
	hdrWebSocketVersion
	hdrHTTP2Settings
	hdrRoute
	hdrFramingAlias
	hdrAdmin
	hdrPrincipal
	hdrFrom
	hdrForwardedPrefix
	hdrRequestedWith
	hdrIPAlias
	hdrResponseOnly
	hdrPing
	hdrTrust
	hdrSetCookie
	hdrChallenge
	hdrLocation
	hdrDisposition
)

const (
	headerTrustKindMask ragel.Class = 0xff
	headerLegacyScan    ragel.Class = 1 << 8
)

var requestParameterKeys = []string{
	"accept-encoding", "cache-control", "pragma", "upgrade-insecure-requests",
	"dnt", "priority", "sec-fetch-site", "sec-fetch-dest", "sec-fetch-user",
	"sec-ch-ua-mobile", "sec-ch-ua-platform",
}

const (
	markHost uint16 = 1 << iota
	markValue
	markStatement
	markQuoted
	markParameter
)

type headerSchema []ragel.HeaderKey

func (s *headerSchema) add(role ragel.Role, class ragel.Class, names ...string) {
	for _, name := range names {
		*s = append(*s, ragel.HeaderKey{Name: name, Role: role, Class: class})
	}
}

func (s headerSchema) compile(prefix string, marks ...ragel.HeaderMark) *ragel.HeaderPlan {
	p, err := ragel.CompileHeaderPlan(ragel.HeaderSpec{Keys: s, HashPrefix: prefix, Marks: marks})
	if err != nil {
		panic(err)
	}
	return p
}

var requestHeaderPlan = func() *ragel.HeaderPlan {
	var s headerSchema
	s.add(hdrParameter, 0, requestParameterKeys...)
	s.add(hdrHost, 0, "host")
	s.add(hdrContentType, 0, "content-type")
	s.add(hdrRPC, 0, "grpc-encoding")
	s.add(hdrConnect, 0, "connect-content-encoding")
	s.add(hdrContentEncoding, 0, "content-encoding")
	s.add(hdrSignature, 0, "x-signature", "x-hub-signature", "x-hub-signature-256",
		"x-stripe-signature", "x-webhook-token", "x-slack-signature")
	s.add(hdrUserAgent, 0, "user-agent")
	s.add(hdrAcceptLanguage, 0, "accept-language")
	s.add(hdrFetchMode, 0, "sec-fetch-mode")
	s.add(hdrBrowser, 0, "sec-ch-ua")
	s.add(hdrAuth, 0, "authorization")
	s.add(hdrAPIKey, 0, "x-api-key")
	s.add(hdrToken, 0, "x-auth-token")
	s.add(hdrContentLength, 0, "content-length")
	s.add(hdrTransferEncoding, 0, "transfer-encoding")
	s.add(hdrReferer, 0, "referer")
	s.add(hdrOrigin, 0, "origin")
	s.add(hdrAccept, 0, "accept")
	s.add(hdrConnection, 0, "connection")
	s.add(hdrTE, 0, "te")
	s.add(hdrCookie, 0, "cookie")
	s.add(hdrProxyAuth, 0, "proxy-authorization")
	s.add(hdrForwardedAuth, 0, "x-forwarded-authorization", "x-authorization")
	s.add(hdrTrailer, 0, "trailer")
	s.add(hdrUpgrade, 0, "upgrade")
	s.add(hdrWebSocketKey, 0, "sec-websocket-key")
	s.add(hdrWebSocketVersion, 0, "sec-websocket-version")
	s.add(hdrHTTP2Settings, 0, "http2-settings")
	s.add(hdrRoute, ragel.Class(trustHeaderRouteOverride)|headerLegacyScan, "x-original-url", "x-rewrite-url", "x-override-url")
	s.add(hdrRoute, 0, "x-envoy-original-path")
	s.add(hdrFramingAlias, 0, "x-transfer-encoding", "transfer-encode", "transfer_encoding",
		"content_length", "x-http-version", "grpc-status")
	s.add(hdrAdmin, 0, "x-admin")
	s.add(hdrPrincipal, 0, "x-role", "x-user")
	s.add(hdrFrom, 0, "from")
	s.add(hdrForwardedPrefix, 0, "x-forwarded-prefix")
	s.add(hdrRequestedWith, 0, "x-requested-with")
	s.add(hdrIPAlias, 0, "x_forwarded_for")
	s.add(hdrResponseOnly, 0, "set-cookie", "location", "x-mailer", "subject", "injected-log")
	s.add(hdrPing, 0, "ping-to")
	s.add(hdrTrust, ragel.Class(trustHeaderIPChain)|headerLegacyScan, "x-forwarded-for")
	s.add(hdrTrust, ragel.Class(trustHeaderIPChain), "x-forwarded", "forwarded-for")
	s.add(hdrTrust, ragel.Class(trustHeaderSingleIP)|headerLegacyScan, "x-real-ip", "true-client-ip", "x-client-ip")
	s.add(hdrTrust, ragel.Class(trustHeaderSingleIP), "cf-connecting-ip", "cf-connecting-ipv6", "fastly-client-ip",
		"x-cluster-client-ip", "x-appengine-user-ip", "x-azure-clientip",
		"x-azure-socketip", "x-envoy-external-address")
	s.add(hdrTrust, ragel.Class(trustHeaderBypassIP)|headerLegacyScan, "x-custom-ip-authorization")
	s.add(hdrTrust, ragel.Class(trustHeaderBypassIP), "x-originating-ip", "x-remote-ip", "x-remote-addr", "client-ip")
	s.add(hdrTrust, ragel.Class(trustHeaderForwarded7239), "forwarded")
	s.add(hdrTrust, ragel.Class(trustHeaderForwardedHost), "x-forwarded-host", "x-host", "x-original-host",
		"x-http-host-override", "x-forwarded-server")
	s.add(hdrTrust, ragel.Class(trustHeaderRouteOverride), "x-forwarded-uri", "x-forwarded-path", "x-invoke-path")
	s.add(hdrTrust, ragel.Class(trustHeaderMethodOverride), "x-http-method-override", "x-http-method", "x-method-override",
		"x-original-method", "x-forwarded-method")
	return s.compile("H:",
		ragel.HeaderMark{Mask: markHost, Roles: []ragel.Role{hdrHost}, Bytes: "'\"${}<>;/\\@"},
		ragel.HeaderMark{Mask: markValue, Roles: []ragel.Role{hdrContentEncoding, hdrAcceptLanguage, hdrTransferEncoding, hdrTrust, hdrRoute}, Bytes: headerValueBytes},
		ragel.HeaderMark{Mask: markStatement, Roles: []ragel.Role{hdrSignature}, Bytes: "<>'\"`${}();|\\%@"},
		ragel.HeaderMark{Mask: markQuoted, Roles: []ragel.Role{hdrBrowser, hdrFetchMode}, Bytes: "<>'`${}()\\|%@"},
		ragel.HeaderMark{Mask: markParameter, Roles: []ragel.Role{hdrParameter, hdrConnection, hdrTE, hdrAccept}, Bytes: "<>'\"`${}();|\\=%@"},
	)
}()

var responseHeaderPlan = func() *ragel.HeaderPlan {
	var s headerSchema
	s.add(hdrContentType, 0, "content-type")
	s.add(hdrContentEncoding, 0, "content-encoding")
	s.add(hdrTransferEncoding, 0, "transfer-encoding")
	s.add(hdrChallenge, 0, "www-authenticate")
	s.add(hdrSetCookie, 0, "set-cookie")
	s.add(hdrLocation, 0, "location")
	s.add(hdrDisposition, 0, "content-disposition")
	s.add(hdrContentLength, 0, "content-length")
	s.add(0, 0, "content-language", "date", "server")
	s.add(0, 0, "cache-control", "pragma", "expires", "last-modified")
	s.add(0, 0, "etag", "age", "accept-ranges", "vary")
	s.add(0, 0, "connection", "content-security-policy", "strict-transport-security", "x-frame-options")
	s.add(0, 0, "x-content-type-options", "access-control-allow-origin", "x-request-id", "referrer-policy")
	s.add(0, 0, "via")
	return s.compile("RH:")
}()

func (b *httpParamBatch) projectedHeaderName(id uint16, lower []byte) string {
	if id != 0 {
		return requestHeaderPlan.Name(id)
	}
	return b.headerName(lower)
}

func headerParameterValue(f *ragel.HeaderLine, val []byte) bool {
	switch f.Role {
	case hdrAccept:
		return f.ValueTags&markParameter != 0 && !isAcceptNegotiation(val)
	case hdrParameter, hdrConnection, hdrTE:
		return f.ValueTags&markParameter != 0
	}
	return true
}

func headerAlternatives(literals ...string) *ragel.LiteralMask {
	terms := make([]ragel.LiteralBit, len(literals))
	for i, text := range literals {
		terms[i].Text = text
	}
	p, err := ragel.CompileLiteralMask(terms)
	if err != nil {
		panic(err)
	}
	return p
}

var responseLoginTerms = headerAlternatives("login", "auth", "sso")
var responseDownloadTerms = headerAlternatives("attachment", "filename=")

func compileHTTPDirection(headers *ragel.HeaderPlan, response bool, terms map[ragel.Role]*ragel.LiteralMask) *ragel.HTTPPlan {
	var cookie, setCookie ragel.Role
	var attr *ragel.SetCookiePlan
	if response {
		setCookie, attr = hdrSetCookie, responseCookieFields
	} else {
		cookie = hdrCookie
	}
	p, err := ragel.CompileHTTPPlan(ragel.HTTPSpec{
		Start: httpStartPlan, Headers: headers, Response: response,
		Length: hdrContentLength, Transfer: hdrTransferEncoding, Cookie: cookie, SetCookie: setCookie, Attributes: attr,
		ContentType: hdrContentType, Media: httpMediaPlan, Terms: terms,
		BodyRules: entityRules(response), LineWindow: 16384,
	})
	if err != nil {
		panic(err)
	}
	return p
}

var requestHTTPPlan = compileHTTPDirection(requestHeaderPlan, false, map[ragel.Role]*ragel.LiteralMask{
	hdrTE: headerAlternatives("chunked"),
})
var responseHTTPPlan = compileHTTPDirection(responseHeaderPlan, true, map[ragel.Role]*ragel.LiteralMask{
	hdrLocation: responseLoginTerms, hdrDisposition: responseDownloadTerms,
})
