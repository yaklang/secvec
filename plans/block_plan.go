package plans

import "github.com/yaklang/minirehs/ragel"

// ChunkSyntax is shared by a live message and an embedded record.
// Only quoted extension values admit high bytes. The DFA maps these to
// a non-token character accepted by both the literal and escape states.
func ChunkSyntax() ragel.BlockSyntax {
	return ragel.BlockSyntax{Prefix: '\r', End: '\n', Separator: ';', Radix: 16,
		Padding: " \t", Leading: " \t\r\n", AdditionalPadding: "\v\f", NonASCII: '(', Suffix: chunkExtensions}
}

var chunkExtensions = func() *ragel.ASCIIClassifier {
	const wsp = "[ \\t]*"
	const token = "[!#$%&'*+.^_\x60|~0-9A-Za-z-]+"
	const quoted = "\"(?:[\\t\\x20-\\x21\\x23-\\x5b\\x5d-\\x7e]|\\\\[\\t\\x20-\\x7e])*\""
	const entry = wsp + token + "(?:" + wsp + "=" + wsp + "(?:" + token + "|" + quoted + "))?"
	p, err := ragel.CompileASCIIClassifier([]string{entry + "(?:" + wsp + ";" + entry + ")*"}, 128)
	if err != nil {
		panic(err)
	}
	return p
}()

// RequestChunks shares framing and header identities between request bodies
// and embedded records. Callers allocate an independent cursor per message.
func RequestChunks() *ragel.ChunkPlan { return transferChunks }

var transferChunks = func() *ragel.ChunkPlan {
	// This is an event limit, not a retained table. Keep the existing
	// request field budget authoritative for ordinary traffic.
	p, err := ragel.CompileChunkPlan(ragel.ChunkSpec{Syntax: ChunkSyntax(), Trailers: RequestHeaderPlan(), MaxTrailers: 1 << 20})
	if err != nil {
		panic(err)
	}
	return p
}()

// Both declared and actual trailer fields use the request grammar's
// IDs. Resolve the policy with that grammar, including at package init.
var forbiddenTrailerKeys = func() (set [257]bool) {
	for _, name := range []string{
		"content-length", "transfer-encoding", "host",
		"content-type", "content-encoding", "authorization",
		"proxy-authorization", "cookie", "te",
		"trailer", "x-forwarded-for", "x-real-ip",
		"forwarded", "x-original-url", "x-rewrite-url",
		"x-override-url", "set-cookie", "x-admin",
		"x-role", "x-user", "x-http-method-override",
		"x-forwarded-host",
	} {
		id := RequestHeaderPlan().Identify([]byte(name)).ID
		if id == 0 || set[id] {
			panic("secvec: undeclared or duplicate trailer role " + name)
		}
		set[id] = true
	}
	return
}()

// ForbiddenTrailer checks the request header identity. Unknown IDs have
// no framing authority and cannot index the declaration table.
func ForbiddenTrailer(id uint16) bool {
	return int(id) < len(forbiddenTrailerKeys) && forbiddenTrailerKeys[id]
}

// ForbiddenTrailerName handles a trailer declaration without an assigned ID.
func ForbiddenTrailerName(key []byte) bool {
	return ForbiddenTrailer(RequestHeaderPlan().Identify(key).ID)
}
