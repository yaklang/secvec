package secvec

import (
	"encoding/base64"
	"encoding/binary"
	"math"
	"strings"
)

// Only the inline detector uses strict RPC framing. Legacy dissections
// continue to expose their original bounded, best-effort field set.
type rpcFormat uint8

const (
	rpcProto rpcFormat = 1 << iota
	rpcFramed
	rpcText
	rpcConnect
	rpcJSON
	rpcUnknown
)

// Match the lower-case media type, never its parameters. In particular
// gRPC with a +proto suffix still requires the five-byte envelope.
func rpcMedia(ct string) rpcFormat {
	if !strings.HasPrefix(ct, "application/") {
		return 0
	}
	media, _, _ := strings.Cut(ct[len("application/"):], ";")
	media = strings.TrimSpace(media)
	switch media {
	case "proto", "protobuf", "x-protobuf", "vnd.google.protobuf":
		return rpcProto
	}
	prefix, suffix, hasSuffix := strings.Cut(media, "+")
	mode := rpcFramed
	switch prefix {
	case "grpc", "grpc-web":
	case "grpc-web-text":
		mode |= rpcText
	case "connect":
		if !hasSuffix {
			return 0
		}
		mode |= rpcConnect
	default:
		return 0
	}
	switch {
	case !hasSuffix || suffix == "proto":
		return mode | rpcProto
	case suffix == "json":
		return mode | rpcJSON
	default:
		return mode | rpcUnknown
	}
}

func (pb *httpParamBatch) isRPC(ct string) bool {
	if pb.regions != nil && pb.regions.screen {
		return pb.regions.rpc != 0
	}
	return isGRPCOrProtobufContentType(ct)
}

type rpcCoding uint8

const (
	rpcIdentity rpcCoding = iota + 1
	rpcGzip
	rpcDeflate
	rpcUnsupported
)

func (c *rpcCoding) set(b []byte) {
	switch {
	case *c != 0:
		*c = rpcUnsupported
	case httpEqualFold(b, "gzip"):
		*c = rpcGzip
	case httpEqualFold(b, "deflate"):
		*c = rpcDeflate
	case httpEqualFold(b, "identity"):
		*c = rpcIdentity
	default:
		*c = rpcUnsupported
	}
}

// A gRPC-Web transport can flush padded Base64 chunks even in the
// middle of a frame. Keep earlier decoded frames when a suffix is bad.
// Return the start of the first undecodable quantum for raw inspection.
func decodeRPCText(raw []byte, maxBytes int) (httpDecoded, []byte) {
	return (*httpParamBatch)(nil).decodeRPCText(raw, maxBytes)
}
func (pb *httpParamBatch) decodeRPCText(raw []byte, maxBytes int) (httpDecoded, []byte) {
	out := pb.decodeSpace(min(maxBytes, base64.StdEncoding.DecodedLen(len(raw))))
	var q [4]byte
	var triple [3]byte
	start, n := 0, 0
	for i, c := range raw {
		if c == '\r' || c == '\n' {
			continue
		}
		if n == 0 {
			start = i
		}
		q[n] = c
		n++
		if n != len(q) {
			continue
		}
		n = 0
		m, err := strictHTTPBase64.Decode(triple[:], q[:])
		if err != nil {
			return httpDecoded{out, HTTPRPCFraming}, raw[start:]
		}
		if m > maxBytes-len(out) {
			return httpDecoded{append(out, triple[:maxBytes-len(out)]...), HTTPBodyDecodeLimit}, nil
		}
		out = append(out, triple[:m]...)
	}
	if n != 0 || len(out) == 0 {
		return httpDecoded{out, HTTPRPCFraming}, raw[start:]
	}
	return httpDecoded{data: out}, nil
}

var strictHTTPBase64 = base64.StdEncoding.Strict()

func (pb *httpParamBatch) rpcFragment(b []byte) {
	pb.stats.mark(HTTPRPCFraming)
	if len(b) != 0 {
		saved := pb.current
		pb.current.container, pb.current.broken = httpOpaque, true
		pb.addBytes(LocBody, "grpc_fragment", pb.fieldString(b), b)
		pb.current = saved
	}
}

func (pb *httpParamBatch) rpcMessage(frame []byte, codec rpcCoding, remaining *int) ([]byte, bool) {
	var d httpDecoded
	switch codec {
	case rpcGzip:
		d = pb.readHTTPGzip(frame, *remaining, true)
	case rpcDeflate:
		d = pb.readHTTPDeflate(frame, *remaining)
	default:
		// Keep a recognizable prefix for inspection, but never treat
		// guessed compression as a verified message boundary.
		pb.stats.mark(HTTPRPCFraming)
		switch {
		case hasGzipHeader(frame):
			d = pb.readHTTPGzip(frame, *remaining, true)
		case hasZlibHeader(frame):
			d = pb.readHTTPDeflate(frame, *remaining)
		default:
			return nil, false
		}
	}
	if d.issue&HTTPContentCoding != 0 {
		pb.stats.mark(HTTPRPCFraming)
	}
	if d.issue&HTTPBodyDecodeLimit != 0 {
		pb.stats.mark(HTTPBodyDecodeLimit)
	}
	*remaining -= len(d.data)
	pb.stats.DecodedBytes += len(d.data)
	return d.data, d.usable()
}

// recordProto only accepts structurally complete records. Prefer the
// original when it is already well formed, including genuine UTF-8 fields.
func (pb *httpParamBatch) recordProto(raw []byte) []byte {
	r := pb.regions
	if r.framing.WireMessage || len(raw) < 2 || len(raw) > r.decodeBytes || pb.stats.Issues != 0 {
		return nil
	}
	part := r.framing.ProtobufPart && r.declaredCT == "multipart/form-data"
	if !part && (r.rpc != rpcProto || !r.framing.RestoreLatin1Binary) {
		return nil
	}
	var dst []byte
	if ok, _ := protoShape(raw, false); !ok {
		if !r.framing.RestoreLatin1Binary {
			return nil
		}
		dst = pb.restoreLatin1(raw)
		if ok, _ := protoShape(dst, false); !ok {
			return nil
		}
	}
	if part {
		msg := raw
		if dst != nil {
			msg = dst
		}
		// An extracted binary part must not be an actual MIME envelope
		// or accidental printable form text.
		if isPrintableUTF8Text(msg) || msg[0] == '-' {
			return nil
		}
		pb.stats.ProtobufPart = true
		r.rpc = rpcProto
	}
	if dst != nil {
		pb.stats.RestoredBinaryBytes = len(raw)
	}
	return dst
}

// restoreLatin1 rejects replacement characters, overlong sequences,
// and code points outside the original byte domain. Borrow disjoint
// scratch storage only when the input actually contains a high byte.
func (pb *httpParamBatch) restoreLatin1(raw []byte) []byte {
	var dst []byte
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c >= 0x80 {
			if c != 0xc2 && c != 0xc3 || i+1 == len(raw) || raw[i+1]&0xc0 != 0x80 {
				return nil
			}
			if dst == nil {
				dst = append(pb.decodeSpace(len(raw)), raw[:i]...)
			}
			i++
			c = (c&3)<<6 | raw[i]&0x3f
		}
		if dst != nil {
			dst = append(dst, c)
		}
	}
	return dst
}

func (pb *httpParamBatch) screenRPC(raw []byte, mode rpcFormat, sketch *httpTokenSketch) int {
	old := pb.current
	pb.current.container = httpRPC
	start := len(pb.slots)
	if mode&rpcFramed == 0 {
		pb.scanProto(raw)
		pb.current = old
		return len(pb.slots) - start
	}
	remaining := pb.regions.decodeBytes
	codec := pb.regions.grpcCoding
	if mode&rpcConnect != 0 {
		codec = pb.regions.connectCoding
	}
	if codec == rpcUnsupported || mode&rpcUnknown != 0 {
		pb.stats.mark(HTTPRPCFraming)
	}
	var tail []byte
	if mode&rpcText != 0 {
		d, rem := pb.decodeRPCText(raw, remaining)
		if d.issue != 0 {
			pb.stats.mark(d.issue)
		}
		pb.stats.DecodedBytes += len(d.data)
		raw, tail = d.data, rem
	}
	for len(raw) > 0 {
		if len(raw) < 5 {
			pb.rpcFragment(raw)
			break
		}
		flag := raw[0]
		size := binary.BigEndian.Uint32(raw[1:5])
		raw = raw[5:]
		length := len(raw)
		if uint64(size) > uint64(length) {
			pb.stats.mark(HTTPRPCFraming)
		} else {
			length = int(size)
		}
		frame := raw[:length]
		raw = raw[length:]
		// gRPC-Web trailers and Connect end-stream envelopes belong
		// to responses. An invalid request frame must not hide a sibling.
		if flag > 1 || mode&rpcUnknown != 0 {
			pb.rpcFragment(frame)
			continue
		}
		if flag == 1 {
			b, ok := pb.rpcMessage(frame, codec, &remaining)
			if !ok {
				pb.rpcFragment(frame)
				continue
			}
			frame = b
		}
		if mode&rpcJSON != 0 {
			scanJSONLeaves2x(frame, nil, "", pb, sketch, math.MaxInt, jsonSingle)
		} else {
			pb.scanProto(frame)
		}
	}
	if len(tail) != 0 {
		pb.rpcFragment(tail)
	}
	pb.current = old
	return len(pb.slots) - start
}

// Without a schema a length-delimited field may be text, a nested
// message, packed data or arbitrary bytes. Keep the complete field as a
// single region, even when it contains NUL or invalid UTF-8. Validate
// the outer wire format, including deprecated, paired group tags.
func (pb *httpParamBatch) scanProto(b []byte) {
	if pb.tryUnwrapFramedInRawProto(b) {
		return
	}
	var prefix = [4]byte{'g', 'r', 'p', 'c'}
	pb.scanProtoSubtree(b, prefix[:], 0)
}

func readWireVarint(b []byte) (uint64, int) {
	val, n := readProtoVarint(b)
	if n == 10 && b[9] > 1 {
		return 0, 0
	}
	return val, n
}
