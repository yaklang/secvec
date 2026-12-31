package plans

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Roles choose the consumer. Trust classification and the legacy
// projection are independent properties of the same wire name.
const (
	HeaderParameter ragel.Role = 1 + iota
	HeaderHost
	HeaderContentType
	HeaderRPC
	HeaderConnect
	HeaderContentEncoding
	HeaderSignature
	HeaderUserAgent
	HeaderAcceptLanguage
	HeaderFetchMode
	HeaderBrowser
	HeaderAuth
	HeaderAPIKey
	HeaderToken
	HeaderCookie
	HeaderContentLength
	HeaderTransferEncoding
	HeaderReferer
	HeaderOrigin
	HeaderProxyAuth
	HeaderForwardedAuth
	HeaderAccept
	HeaderTE
	HeaderTrailer
	HeaderConnection
	HeaderUpgrade
	HeaderWebSocketKey
	HeaderWebSocketVersion
	HeaderHTTP2Settings
	HeaderRoute
	HeaderFramingAlias
	HeaderAdmin
	HeaderPrincipal
	HeaderFrom
	HeaderForwardedPrefix
	HeaderRequestedWith
	HeaderIPAlias
	HeaderResponseOnly
	HeaderPing
	hdrTrust
	HeaderSetCookie
	HeaderChallenge
	HeaderLocation
	HeaderDisposition
	HeaderNegotiation
)

// HeaderTrust exports the compiled property role for proxy/client trust headers.
const HeaderTrust = hdrTrust

const (
	HeaderTrustKindMask ragel.Class = 0xff
	HeaderLegacyScan    ragel.Class = 1 << 8
)

var requestParameterKeys = []string{
	"accept-encoding", "cache-control", "pragma", "upgrade-insecure-requests",
	"dnt", "priority", "sec-fetch-site", "sec-fetch-dest", "sec-fetch-user",
	"sec-ch-ua-mobile", "sec-ch-ua-platform",
}

const (
	MarkHost uint16 = 1 << iota
	MarkValue
	MarkStatement
	MarkQuoted
	MarkParameter
)

// Structured metadata uses quotes, versions and parenthesized brand
// parts. The property marks route the entire field to consumers. Preserve
// other metacharacters separately for the anomaly coordinate.
const hintMarks = "<>'`${}\\|%@"

var hintMask = func() (m [4]uint64) {
	for i := range len(hintMarks) {
		b := hintMarks[i]
		m[b>>6] |= 1 << (b & 63)
	}
	return
}()

func HintOperand(mask [4]uint64) bool {
	return mask[0]&hintMask[0]|mask[1]&hintMask[1] != 0
}

type HeaderSchema []ragel.PropertyKey

func (s *HeaderSchema) Add(role ragel.Role, class ragel.Class, names ...string) {
	for _, name := range names {
		*s = append(*s, ragel.PropertyKey{Name: name, Role: role, Class: class})
	}
}

func (s HeaderSchema) Compile(prefix string, marks ...ragel.PropertyMark) *ragel.PropertyPlan {
	p, err := ragel.CompilePropertyPlan(HeaderSyntax(ragel.PropertySpec{Keys: s, HashPrefix: prefix, Marks: marks}))
	if err != nil {
		panic(err)
	}
	return p
}

var requestHeaderPlan = func() *ragel.PropertyPlan {
	var s HeaderSchema
	s.Add(HeaderParameter, 0, requestParameterKeys...)
	s.Add(HeaderHost, 0, "host")
	s.Add(HeaderContentType, 0, "content-type")
	s.Add(HeaderRPC, 0, "grpc-encoding")
	s.Add(HeaderConnect, 0, "connect-content-encoding")
	s.Add(HeaderContentEncoding, 0, "content-encoding")
	s.Add(HeaderSignature, 0, "x-signature", "x-hub-signature", "x-hub-signature-256",
		"x-stripe-signature", "x-webhook-token", "x-slack-signature")
	s.Add(HeaderUserAgent, 0, "user-agent")
	s.Add(HeaderAcceptLanguage, 0, "accept-language")
	s.Add(HeaderFetchMode, 0, "sec-fetch-mode")
	s.Add(HeaderBrowser, 0, "sec-ch-ua")
	s.Add(HeaderAuth, 0, "authorization")
	s.Add(HeaderAPIKey, 0, "x-api-key")
	s.Add(HeaderToken, 0, "x-auth-token")
	s.Add(HeaderContentLength, 0, "content-length")
	s.Add(HeaderTransferEncoding, 0, "transfer-encoding")
	s.Add(HeaderReferer, 0, "referer")
	s.Add(HeaderOrigin, 0, "origin")
	s.Add(HeaderAccept, 0, "accept")
	s.Add(HeaderNegotiation, 0, "accept-charset")
	s.Add(HeaderConnection, 0, "connection")
	s.Add(HeaderTE, 0, "te")
	s.Add(HeaderCookie, 0, "cookie")
	s.Add(HeaderProxyAuth, 0, "proxy-authorization")
	s.Add(HeaderForwardedAuth, 0, "x-forwarded-authorization", "x-authorization")
	s.Add(HeaderTrailer, 0, "trailer")
	s.Add(HeaderUpgrade, 0, "upgrade")
	s.Add(HeaderWebSocketKey, 0, "sec-websocket-key")
	s.Add(HeaderWebSocketVersion, 0, "sec-websocket-version")
	s.Add(HeaderHTTP2Settings, 0, "http2-settings")
	s.Add(HeaderRoute, ragel.Class(TrustHeaderRouteOverride)|HeaderLegacyScan, "x-original-url", "x-rewrite-url", "x-override-url")
	s.Add(HeaderRoute, 0, "x-envoy-original-path")
	s.Add(HeaderFramingAlias, 0, "x-transfer-encoding", "transfer-encode", "transfer_encoding",
		"content_length", "x-http-version", "grpc-status")
	s.Add(HeaderAdmin, 0, "x-admin")
	s.Add(HeaderPrincipal, 0, "x-role", "x-user")
	s.Add(HeaderFrom, 0, "from")
	s.Add(HeaderForwardedPrefix, 0, "x-forwarded-prefix")
	s.Add(HeaderRequestedWith, 0, "x-requested-with")
	s.Add(HeaderIPAlias, 0, "x_forwarded_for")
	s.Add(HeaderResponseOnly, 0, "set-cookie", "location", "x-mailer", "subject", "injected-log")
	s.Add(HeaderPing, 0, "ping-to")
	s.Add(hdrTrust, ragel.Class(TrustHeaderIPChain)|HeaderLegacyScan, "x-forwarded-for")
	s.Add(hdrTrust, ragel.Class(TrustHeaderIPChain), "x-forwarded", "forwarded-for")
	s.Add(hdrTrust, ragel.Class(TrustHeaderSingleIP)|HeaderLegacyScan, "x-real-ip", "true-client-ip", "x-client-ip")
	s.Add(hdrTrust, ragel.Class(TrustHeaderSingleIP), "cf-connecting-ip", "cf-connecting-ipv6", "fastly-client-ip",
		"x-cluster-client-ip", "x-appengine-user-ip", "x-azure-clientip",
		"x-azure-socketip", "x-envoy-external-address")
	s.Add(hdrTrust, ragel.Class(TrustHeaderBypassIP)|HeaderLegacyScan, "x-custom-ip-authorization")
	s.Add(hdrTrust, ragel.Class(TrustHeaderBypassIP), "x-originating-ip", "x-remote-ip", "x-remote-addr", "client-ip")
	s.Add(hdrTrust, ragel.Class(TrustHeaderForwarded7239), "forwarded")
	s.Add(hdrTrust, ragel.Class(TrustHeaderForwardedHost), "x-forwarded-host", "x-host", "x-original-host",
		"x-http-host-override", "x-forwarded-server")
	s.Add(hdrTrust, ragel.Class(TrustHeaderRouteOverride), "x-forwarded-uri", "x-forwarded-path", "x-invoke-path")
	s.Add(hdrTrust, ragel.Class(TrustHeaderMethodOverride), "x-http-method-override", "x-http-method", "x-method-override",
		"x-original-method", "x-forwarded-method")
	return s.Compile("H:",
		ragel.PropertyMark{Mask: MarkHost, Roles: []ragel.Role{HeaderHost}, Bytes: "'\"${}<>;/\\@"},
		ragel.PropertyMark{Mask: MarkValue, Roles: []ragel.Role{HeaderContentEncoding, HeaderAcceptLanguage, HeaderTransferEncoding, hdrTrust, HeaderRoute}, Bytes: HeaderValueBytes},
		ragel.PropertyMark{Mask: MarkStatement, Roles: []ragel.Role{HeaderSignature}, Bytes: "<>'\"`${}();|\\%@"},
		ragel.PropertyMark{Mask: MarkQuoted, Roles: []ragel.Role{HeaderBrowser, HeaderFetchMode}, Bytes: hintMarks + "()"},
		ragel.PropertyMark{Mask: MarkParameter, Roles: []ragel.Role{HeaderParameter, HeaderConnection, HeaderTE, HeaderAccept}, Bytes: "<>'\"`${}();|\\=%@"},
	)
}()

var responseHeaderPlan = func() *ragel.PropertyPlan {
	var s HeaderSchema
	s.Add(HeaderContentType, 0, "content-type")
	s.Add(HeaderContentEncoding, 0, "content-encoding")
	s.Add(HeaderTransferEncoding, 0, "transfer-encoding")
	s.Add(HeaderChallenge, 0, "www-authenticate")
	s.Add(HeaderSetCookie, 0, "set-cookie")
	s.Add(HeaderLocation, 0, "location")
	s.Add(HeaderDisposition, 0, "content-disposition")
	s.Add(HeaderContentLength, 0, "content-length")
	s.Add(0, 0, "content-language", "date", "server")
	s.Add(0, 0, "cache-control", "pragma", "expires", "last-modified")
	s.Add(0, 0, "etag", "age", "accept-ranges", "vary")
	s.Add(0, 0, "connection", "content-security-policy", "strict-transport-security", "x-frame-options")
	s.Add(0, 0, "x-content-type-options", "access-control-allow-origin", "x-request-id", "referrer-policy")
	s.Add(0, 0, "via")
	return s.Compile("RH:")
}()

var responseLoginTerms = headerAlternatives("login", "auth", "sso")
var responseDownloadTerms = headerAlternatives("attachment", "filename=")

// HeaderSyntax is the only source of physical key delimiters and
// the accepted key alphabet for these records.
func HeaderSyntax(s ragel.PropertySpec) ragel.PropertySpec {
	s.Assign, s.End, s.Tail = ':', '\n', '\r'
	s.Trim = " \t\r\n"
	s.NameBytes = fieldNameBytes
	return s
}

func compileHTTPDirection(headers *ragel.PropertyPlan, response bool, terms map[ragel.Role]*ragel.LiteralMask) *Direction {
	actions := []ragel.PropertyAction{
		{Role: HeaderContentLength, Decimal: true},
		{Role: HeaderTransferEncoding, Words: transferWords, Spacing: ' '},
		{Role: HeaderContentType, Format: media},
	}
	var exact *ragel.PropertyValues
	var err error
	if response {
		actions = append(actions, ragel.PropertyAction{Role: HeaderSetCookie, Parameters: responseCookieFields})
	} else {
		actions = append(actions, ragel.PropertyAction{Role: HeaderCookie, List: true})
		exact, err = fieldplan.ProtocolBook().BindProperties(headers)
		if err != nil {
			panic(err)
		}
	}
	for role, m := range terms {
		actions = append(actions, ragel.PropertyAction{Role: role, Words: m})
	}
	properties, err := headers.Bind(exact, actions...)
	if err != nil {
		panic(err)
	}
	body, err := ragel.CompileSelector(ragel.Schema{Media: media, Grammar: ragel.Grammar{Rules: entityRules(response)}})
	if err != nil {
		panic(err)
	}
	p := &Direction{program: properties, keys: headers, response: response, body: body, window: 16384}
	p.plain = p.evaluateBody(ragel.MediaReference{})
	return p
}

var transferWords = func() *ragel.LiteralMask {
	m, err := ragel.CompileLiteralMask([]ragel.LiteralBit{{Bit: 0, Text: "chunked"}, {Bit: 1, Text: "identity"}})
	if err != nil {
		panic(err)
	}
	return m
}()

var requestHead = compileHTTPDirection(requestHeaderPlan, false, map[ragel.Role]*ragel.LiteralMask{
	HeaderTE: headerAlternatives("chunked"),
})
var responseHead = compileHTTPDirection(responseHeaderPlan, true, map[ragel.Role]*ragel.LiteralMask{
	HeaderLocation: responseLoginTerms, HeaderDisposition: responseDownloadTerms,
})

func RequestParameterKeys() []string { return append([]string(nil), requestParameterKeys...) }

func RequestHeaderPlan() *ragel.PropertyPlan { return requestHeaderPlan }

func ResponseHeaderPlan() *ragel.PropertyPlan { return responseHeaderPlan }

func RequestHead() *Direction { return requestHead }

func ResponseHead() *Direction { return responseHead }

// ContinuedHeader is the bounded unfolding grammar for a value already
// positioned at its first physical record.
var continuedHeader = func() *ragel.ContinuedLinePlan {
	p, err := ragel.CompileContinuedLine([2]byte{'\r', '\n'}, " \t", ' ')
	if err != nil {
		panic(err)
	}
	return p
}()

func ContinuedHeader() *ragel.ContinuedLinePlan { return continuedHeader }
