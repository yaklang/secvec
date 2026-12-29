package secvec

import (
	"bytes"

	"github.com/yaklang/minirehs/ragel"
)

// HTTPFramingOptions describes the representation received by the
// screening APIs. Zero accepts a separately delimited body (common for
// reconstructed records) and reports obsolete header folding as a gap.
type HTTPFramingOptions struct {
	// WireMessage requires exactly one HTTP/1 request, including length
	// or transfer framing whenever there are bytes after its header.
	WireMessage bool
	// UnfoldHeaders is for deployments whose upstream explicitly accepts
	// obsolete folding in ordinary fields and replaces it with spaces.
	// The scanner retains a protocol observation. Framing, authentication,
	// routing and other specially interpreted headers stay strict.
	UnfoldHeaders bool
	// JSONContainers is only for endpoints that consume a stream of
	// consecutive JSON objects or arrays in an application/json or
	// text/json entity. Additional documents remain observable protocol
	// anomalies. A scalar, malformed document or budget gap stays a gap.
	JSONContainers bool
	// Base64JSON additionally accepts one canonical standard Base64
	// envelope around a JSON object or array in application/json or
	// text/json. Enable only when the endpoint interprets this encoding.
	// Plain JSON still uses the normal parser. An envelope is a protocol
	// observation even when decoding and JSON validation both succeed.
	Base64JSON bool
	// JSONSingleQuotes accepts unescaped single-quoted strings inside
	// an application/json or text/json container. JSONBareKeys accepts
	// ASCII identifier keys. These are independent endpoint contracts,
	// not a JavaScript parser. Both remain visible protocol anomalies.
	// Neither applies to an embedded document, a scalar or NDJSON.
	JSONSingleQuotes bool
	JSONBareKeys     bool
	// UntrustedClientIPHeaders treats client-IP trust headers (X-Forwarded-For,
	// X-Real-IP, Forwarded, etc.) as direct untrusted edge ingress, flagging any
	// loopback or private IP claims even without a subsequent public proxy hop.
	UntrustedClientIPHeaders bool
	// RecoverPlaintextCoding allows endpoints behind partial-decompression taps
	// that leave a stale Content-Encoding header on recognizable plaintext bodies
	// (JSON/Form/XML/Multipart) to record DeclaredCodingMismatch without marking
	// the request Incomplete. Leave false on direct wire traffic.
	RecoverPlaintextCoding bool
	// RestoreLatin1Binary is for record exporters that mapped each byte
	// of a protobuf or gzip entity to the same Unicode code point and
	// emitted UTF-8. Requires a lossless inverse and a valid envelope.
	// Never inferred from headers. WireMessage disables this option.
	RestoreLatin1Binary bool
	// ProtobufPart accepts a complete, independently delimited protobuf
	// part when an exporter preserved only the bare multipart/form-data
	// media type. Requires an explicit upstream contract. A wire request
	// or any declared boundary always uses the normal multipart parser.
	ProtobufPart bool
}

const maxHeaderUnfoldBytes = 8192

func startsContinuation(b []byte) bool {
	return len(b) > 0 && (b[0] == ' ' || b[0] == '\t')
}

var ordinaryHeaderPrefixPlan = mustBytePatternPlan(ragel.BytePattern{ID: 0, Text: "content-"}, ragel.BytePattern{ID: 1, Text: "x-forwarded-"})

// The caller has already handled headers with dedicated interpretations.
// Also keep intermediary controls and method overrides out of recovery.
func ordinaryHeader(key []byte) bool {
	switch string(key) {
	case "connection", "upgrade", "te", "trailer", "expect", "forwarded", "via", "proxy-authorization", "proxy-connection", "ping-to", "x-http-method-override", "x-http-method", "x-method-override", "x-original-method", "x-original-host", "x-forwarded-uri":
		return false
	}
	return ordinaryHeaderPrefixPlan.MatchPrefix(key) == 0
}

// Walk continuation boundaries inside the remaining budget. The length
// excludes the final CRLF. A short or malformed line cannot hide a later
// header. Failed recovery leaves the cursor at the first continuation.
func foldedHeaderSize(src []byte, first, budget int) int {
	if budget <= 0 || first < 0 || first > budget {
		return 0
	}
	src = src[:min(len(src), budget+3)]
	end := first
	for end+2 <= len(src) && end <= budget && src[end] == '\r' && src[end+1] == '\n' {
		rest := src[end+2:]
		if !startsContinuation(rest) {
			return end
		}
		i := bytes.IndexByte(rest, '\n')
		if i < 1 {
			return 0
		}
		end += i + 1
	}
	return 0
}

// Replace framing whitespace one for one to retain the source position
// of every byte. Only complete CRLF plus whitespace sequences are valid.
func unfoldHTTPValue(dst, src []byte) bool {
	for i := 0; i < len(src); i++ {
		b := src[i]
		if b == '\r' {
			if i+2 >= len(src) || src[i+1] != '\n' || !startsContinuation(src[i+2:]) {
				return false
			}
			dst[i], dst[i+1] = ' ', ' '
			i += 2
			for i < len(src) && (src[i] == ' ' || src[i] == '\t') {
				dst[i] = ' '
				i++
			}
			// A continuation which could also be read as a new header
			// must not hide a framing field or a separate value.
			if n := httpTokenLength(src[i:]); n != 0 {
				tail := skipHTTPWhitespace(src[i+n:])
				if len(tail) > 0 && tail[0] == ':' {
					return false
				}
			}
			i--
		} else {
			if b < 32 && b != '\t' || b == 127 {
				return false
			}
			dst[i] = b
		}
	}
	return true
}

func (pb *httpParamBatch) unfoldHeader(key, block, line, rest []byte, colon int) ([]byte, bool) {
	// Avoid expensive lookahead on a sequence of malformed continuations.
	b := pb.regions
	if b.unfoldFailed || len(block)-len(rest) != len(line)+2 || !httpFieldName(line[:colon]) || !ordinaryHeader(key) {
		return nil, false
	}
	src := block[colon+1:]
	budget := min(maxHeaderUnfoldBytes, b.decodeBytes) - pb.stats.UnfoldedBytes
	n := foldedHeaderSize(src, len(line)-colon-1, budget)
	if n <= 0 {
		b.unfoldFailed = true
		return nil, false
	}
	dst := pb.allocScratch(n)
	if !unfoldHTTPValue(dst, src[:n]) {
		b.unfoldFailed = true
		return nil, false
	}
	pb.stats.UnfoldedHeaders++
	pb.stats.UnfoldedBytes += n
	pb.stats.DecodedBytes += n
	b.publishedBytes = 0
	val := trimASCIISpaceBytes(dst)
	if len(val) != 0 {
		original := trimASCIISpaceBytes(src[:n])
		pb.current.unfolded = true
		pb.addBytes(LocHeader, pb.headerName(key), pb.fieldString(original), val)
		pb.current.unfolded = false
	}
	return src[n+2:], true
}
