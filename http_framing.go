package secvec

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
