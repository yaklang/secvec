package secvec

import "github.com/yaklang/minirehs/ragel"

// The primary separator for a header line is its NUL marker. The
// request line uses the existing strict and permissive column grammars.
var httpHeaderLines = ragel.CompileColumnPlan(0, 0).Lines('\n', '\r')
var httpStartLines = requestColumns.Lines('\n', '\r')

// The first group requires only a parameter delimiter check unless a
// continuation follows. All other fields keep their ordinary dispatch.
var requestParameterKeys = []string{
	"accept-encoding", "cache-control", "pragma", "upgrade-insecure-requests",
	"dnt", "priority", "sec-fetch-site", "sec-fetch-dest", "sec-fetch-user",
	"sec-ch-ua-mobile", "sec-ch-ua-platform",
}

var requestHeaderTokens = ragel.CompileFoldedTokenPlan(':', lowerHTTPToken, "H:")

var requestHeaderPlan, requestHeaderKeys, requestHeaderHashes = func() (*ragel.FieldKeyPlan, [][]byte, []uint64) {
	names := append(requestParameterKeys,
		"host", "content-type", "grpc-encoding", "connect-content-encoding",
		"content-encoding", "x-signature", "x-hub-signature", "x-hub-signature-256",
		"x-stripe-signature", "x-webhook-token", "x-slack-signature", "user-agent",
		"accept-language", "sec-fetch-mode", "sec-ch-ua", "authorization",
		"x-api-key", "x-auth-token", "content-length", "transfer-encoding",
		"referer", "origin",
		"accept", "connection", "te", "cookie",
	)
	low := make([][]byte, len(names)+1)
	hashes := make([]uint64, len(names)+1)
	for i, k := range names {
		low[i+1] = []byte(k)
		var buf [48]byte
		n, h := requestHeaderTokens.Prefix([]byte(k+":"), buf[:])
		hashes[i+1] = h
		if n != len(k)+1 || string(buf[:n-1]) != k {
			panic("secvec: invalid header declaration")
		}
	}
	p, err := ragel.CompileFieldKeyPlan(':', names)
	if err != nil {
		panic(err)
	}
	return p, low, hashes
}()

// An exact field match fixes the complete token of the response sketch.
// Compute its wire hash once at declaration time. The input's value and
// the number and order of repeated fields remain request-local.
type responseHeaderKey struct {
	low  []byte
	hash uint64
}

var responseHeaderPlan, responseHeaderKeys = func() (*ragel.FieldKeyPlan, []responseHeaderKey) {
	names := []string{
		"content-type", "content-encoding", "transfer-encoding", "www-authenticate", "set-cookie",
		"location", "content-disposition", "content-length", "content-language", "date",
		"server", "cache-control", "pragma", "expires", "last-modified", "etag", "age",
		"accept-ranges", "vary", "connection", "content-security-policy",
		"strict-transport-security", "x-frame-options", "x-content-type-options",
		"access-control-allow-origin", "x-request-id", "referrer-policy", "via",
	}
	keys := make([]responseHeaderKey, len(names)+1)
	for i, name := range names {
		var buf [48]byte
		n, hash := responseHeaderTokens.Prefix([]byte(name+":"), buf[:])
		if n != len(name)+1 || string(buf[:n-1]) != name {
			panic("secvec: invalid response header declaration")
		}
		keys[i+1] = responseHeaderKey{low: []byte(name), hash: hash}
	}
	plan, err := ragel.CompileFieldKeyPlan(':', names)
	if err != nil {
		panic(err)
	}
	return plan, keys
}()

var responseHeaderTokens = ragel.CompileFoldedTokenPlan(':', lowerHTTPToken, "RH:")

const (
	mediaMultipart = iota
	mediaOctets
	mediaBoundary
	mediaDashBoundary
)

// The raw occurrence test includes parameters and comma-separated media.
// Do not infer this from the normalized media type or a later occurrence.
var rawContentTypePlan = func() *ragel.LiteralMask {
	p, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
		{Bit: mediaMultipart, Text: "multipart/"}, {Bit: mediaOctets, Text: "octet-stream"},
		{Bit: mediaBoundary, Text: "boundary="}, {Bit: mediaDashBoundary, Text: "boundary=--"},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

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
