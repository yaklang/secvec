package secvec

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"strconv"
	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/transform"
)

const maxDeobfuscatedHTTPBodyBytes = 64 * 1024

// TranscodeHTTPText is the external encoding adapter for plans.CharsetOptions.
// The plan owns label recognition and the output limit. This adapter sees
// only an already resolved codec and the source and destination buffers.
func TranscodeHTTPText(codec plans.TextCodec, dst, src []byte) (int, ragel.GrammarStatus) {
	var enc encoding.Encoding
	switch codec {
	case plans.CodecGB18030:
		enc = simplifiedchinese.GB18030
	case plans.CodecGBK:
		enc = simplifiedchinese.GBK
	case plans.CodecShiftJIS:
		enc = japanese.ShiftJIS
	default:
		return 0, ragel.Invalid
	}
	n, read, err := enc.NewDecoder().Transform(dst, src, true)
	if err == transform.ErrShortDst {
		return n, ragel.Overflow
	}
	if err != nil || read != len(src) {
		return n, ragel.Invalid
	}
	return n, 0
}

// ProjectHTTPText maps syntax and capacity facts to the existing HTTP
// issue bits. A malformed observation may still retain a bounded prefix.
func ProjectHTTPText(v plans.CharsetResult) ([]byte, bool, HTTPScanIssue) {
	var issue HTTPScanIssue
	if v.Status&ragel.Invalid != 0 {
		issue |= HTTPCharsetError
	}
	if v.Status&ragel.Overflow != 0 {
		issue |= HTTPBodyDecodeLimit
	}
	return v.Body, v.Changed, issue
}

func (pb *httpParamBatch) normalizeCharset(body []byte, contentType string, maxBytes int, screen bool) ([]byte, bool, HTTPScanIssue) {
	opts := plans.CharsetOptions{Transcode: TranscodeHTTPText, Limit: maxBytes, Screen: screen}
	if pb != nil {
		opts.Reserve = pb.decodeSpace
		opts.Spare = len(pb.arena) - pb.arenaUsed
		opts.Offsets = pb.regions != nil && pb.regions.fold.enabled && pb.regions.fold.base > 0
	}
	v := opts.Read(body, contentType)
	if len(v.RawOffsets) != 0 {
		pb.regions.fold.entity, pb.regions.fold.offsets = v.Body, v.RawOffsets
		pb.regions.fold.original = v.Spelling
	}
	return ProjectHTTPText(v)
}
func (pb *httpParamBatch) declaredText(body []byte, ct string, budget int) ([]byte, bool, HTTPScanIssue) {
	o := plans.CharsetOptions{Transcode: TranscodeHTTPText, Limit: budget, Reserve: pb.decodeSpace}
	return ProjectHTTPText(o.Declared(body, ct))
}

func (pb *httpParamBatch) isPureBinaryMediaWithoutPolyglot(partBody []byte) bool {
	if len(partBody) < 8 {
		return false
	}
	isBinaryMagic := (len(partBody) >= 8 && bytes.Equal(partBody[:8], []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a})) ||
		(len(partBody) >= 3 && partBody[0] == 0xff && partBody[1] == 0xd8 && partBody[2] == 0xff) ||
		(len(partBody) >= 6 && (bytes.Equal(partBody[:6], []byte("GIF87a")) || bytes.Equal(partBody[:6], []byte("GIF89a")))) ||
		(len(partBody) >= 12 && bytes.Equal(partBody[:4], []byte("RIFF")) && bytes.Equal(partBody[8:12], []byte("WEBP")))
	if !isBinaryMagic {
		return false
	}
	// Scan up to first 4 KB + last 512 B for polyglot WebShell / XSS / XXE / JNDI payloads embedded in image comments!
	if pb.hasPolyglotScriptMarker(partBody[:min(len(partBody), 4096)]) {
		return false
	}
	if len(partBody) > 4096 {
		tail := partBody[len(partBody)-min(512, len(partBody)-4096):]
		if pb.hasPolyglotScriptMarker(tail) {
			return false
		}
	}
	return true
}

func (pb *httpParamBatch) hasPolyglotScriptMarker(b []byte) bool {
	hr := getRulesEngine().http()
	return pb.wire.scanWire(hr.httpWireProg, b, &pb.stats).HasFlag(hr.httpWireFlags.polyglotMagic)
}

// ==================== gRPC-Web / Connect / Protobuf Frame Dissector ====================

func dissectGRPCWebBody2x(body []byte, contentType string, pb *httpParamBatch, sketch *httpTokenSketch, limit int) (int, bool) {
	if len(body) < 5 {
		return 0, false
	}
	cm := plans.CharsetMedia().ClassifyString(contentType)
	raw := body
	if cm&(1<<plans.CharsetGRPCWebText) != 0 {
		cleanB64 := bytes.TrimSpace(raw)
		if len(cleanB64) > maxDeobfuscatedHTTPBodyBytes {
			cleanB64 = cleanB64[:maxDeobfuscatedHTTPBodyBytes]
		}
		dec := make([]byte, base64.StdEncoding.DecodedLen(len(cleanB64)))
		if n, err := base64.StdEncoding.Decode(dec, cleanB64); err == nil && n >= 5 {
			raw = dec[:n]
		}
	}

	added := 0
	frames := 0
	rem := raw
	for len(rem) >= 5 && frames < 16 && added < limit {
		flag := rem[0]
		// Standard gRPC / gRPC-Web frame flags use bit 0 (compressed) and bit 7 (trailer); other bits must be 0.
		if (flag &^ 0x81) != 0 {
			break
		}
		fLen := int(binary.BigEndian.Uint32(rem[1:5]))
		if fLen < 0 || fLen > maxDeobfuscatedHTTPBodyBytes*4 || 5+fLen > len(rem) {
			break
		}
		frame := rem[5 : 5+fLen]
		rem = rem[5+fLen:]
		frames++
		if fLen == 0 {
			continue
		}
		if (flag & 0x01) != 0 {
			if dec, ok := readGzipBounded(frame, maxDeobfuscatedHTTPBodyBytes); ok {
				frame = dec
			} else if dec, ok := readDeflateBounded(frame, maxDeobfuscatedHTTPBodyBytes); ok {
				frame = dec
			}
		}
		if (flag & 0x80) != 0 {
			// Trailer frame (HTTP-like key: value lines)
			if bytes.IndexAny(frame, "<>'\"`${}();|\\") >= 0 && added < limit {
				pb.addPrefixValue(LocBody, "grpc_trailer", pb.fieldString(frame[:minInt(len(frame), 256)]), frame)
				added++
			}
			continue
		}
		fTrim := trimASCIISpaceBytes(frame)
		if len(fTrim) > 0 && (fTrim[0] == '{' || fTrim[0] == '[' || cm&(1<<plans.CharsetPlusJSON) != 0) {
			c, _ := scanJSONLeaves2x(fTrim, nil, "", pb, sketch, limit-added, jsonSingle)
			added += c
			continue
		}
		added += extractProtobufStrings2x(frame, 0, pb, limit-added)
	}

	// Raw unframed application/x-protobuf body without 5-byte gRPC prefix.
	if frames == 0 && cm&(1<<plans.CharsetProto) != 0 {
		c := extractProtobufStrings2x(raw, 0, pb, limit)
		return c, c > 0
	}
	if frames > 0 && len(rem) > 0 {
		pb.stats.mark(HTTPRPCFraming)
	}
	return added, frames > 0
}

func readProtoVarint(b []byte) (val uint64, n int) {
	for i := 0; i < len(b) && i < 10; i++ {
		c := b[i]
		val |= uint64(c&0x7f) << uint(7*i)
		if c < 0x80 {
			return val, i + 1
		}
	}
	return 0, 0
}

func isPrintableUTF8Payload(b []byte) bool {
	if len(b) == 0 || !utf8.Valid(b) {
		return false
	}
	ctrl := 0
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c < 0x20 && c != '\t' && c != '\n' && c != '\r' {
			ctrl++
		}
	}
	return ctrl*20 <= len(b)
}

func extractProtobufStrings2x(b []byte, depth int, pb *httpParamBatch, limit int) int {
	if len(b) == 0 || limit <= 0 || depth > 4 {
		return 0
	}
	added := 0
	pos := 0
	validWire := true
	for pos < len(b) && added < limit {
		tag, nTag := readProtoVarint(b[pos:])
		if nTag == 0 || tag == 0 {
			validWire = false
			break
		}
		pos += nTag
		fieldNum := int(tag >> 3)
		wireType := int(tag & 0x07)
		if fieldNum <= 0 || fieldNum > 536870911 {
			validWire = false
			break
		}
		switch wireType {
		case 0: // Varint
			_, nV := readProtoVarint(b[pos:])
			if nV == 0 {
				validWire = false
			}
			pos += nV
		case 1: // 64-bit
			if pos+8 > len(b) {
				validWire = false
			}
			pos += 8
		case 5: // 32-bit
			if pos+4 > len(b) {
				validWire = false
			}
			pos += 4
		case 2: // Length-delimited (string, bytes, nested message)
			lVal, nL := readProtoVarint(b[pos:])
			if nL == 0 || lVal > uint64(len(b)-pos-nL) {
				validWire = false
				break
			}
			pos += nL
			seg := b[pos : pos+int(lVal)]
			pos += int(lVal)
			if len(seg) == 0 {
				continue
			}
			if isPrintableUTF8Payload(seg) {
				name := "grpc." + strconv.Itoa(fieldNum)
				pb.current.rpcField = true
				pb.addPrefixValue(LocBody, name, pb.fieldString(seg[:minInt(len(seg), 512)]), seg)
				pb.current.rpcField = false
				added++
			} else if depth < 3 && len(seg) >= 3 {
				added += extractProtobufStrings2x(seg, depth+1, pb, limit-added)
			}
		default:
			validWire = false
		}
		if !validWire {
			break
		}
	}
	if added > 0 {
		return added
	}
	// Fallback: extract printable ASCII/UTF-8 runs >= 4 bytes from partially truncated binary frame.
	start := -1
	for i := 0; i <= len(b) && added < limit; i++ {
		isPrint := i < len(b) && ((b[i] >= 0x20 && b[i] <= 0x7e) || b[i] == '\t' || b[i] == '\n' || b[i] == '\r')
		if isPrint {
			if start < 0 {
				start = i
			}
		} else if start >= 0 {
			if i-start >= 4 {
				seg := b[start:i]
				pb.addPrefixValue(LocBody, "grpc_span", pb.fieldString(seg[:minInt(len(seg), 512)]), seg)
				added++
			}
			start = -1
		}
	}
	return added
}
