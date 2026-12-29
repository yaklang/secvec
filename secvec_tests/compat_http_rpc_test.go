//go:build minirehs_regions

package secvec_tests

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"math"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func rpcTestFrame(flag byte, msg []byte) []byte {
	b := binary.BigEndian.AppendUint32([]byte{flag}, uint32(len(msg)))
	return append(b, msg...)
}

func rpcTestScalar(text string) []byte {
	return append(binary.AppendUvarint([]byte{10}, uint64(len(text))), text...)
}

const testRPCHeader = "Content-Type: application/grpc-web+proto\r\n"

const testRPCText = "Content-Type: application/grpc-web-text+proto\r\n"

func TestScreenRPCFraming(t *testing.T) {
	_, cfg, w := screenWorker(t)
	bad := secvec.HTTPRPCFraming
	msg := rpcTestScalar("check.oastify.com")
	frame := rpcTestFrame(0, msg)
	for _, b := range [][]byte{{0}, {1, 2, 3}, {0, 1, 2, 3, 4}, {0, 255, 255, 255, 255}, frame[:len(frame)-1], rpcTestFrame(0x80, nil), rpcTestFrame(0x02, nil), msg} {
		screenBody(t, cfg, w, testRPCHeader, b, bad)
	}
	for _, prefix := range [][]byte{rpcTestFrame(0x02, []byte("unknown")), rpcTestFrame(1, []byte("plain")), rpcTestFrame(0, []byte{0x80})} {
		d := screenBody(t, cfg, w, testRPCHeader, append(prefix, frame...), bad)
		if !d.Alert || d.Evidence.Kind != secvec.HTTPBehaviorCallback {
			t.Fatal("dropped evidence after malformed envelope")
		}
	}
	for _, b := range [][]byte{append(frame, 0, 0), rpcTestFrame(0, append(msg, 0))} {
		d := screenBody(t, cfg, w, testRPCHeader, b, bad)
		if !d.Alert || d.Evidence.Kind != secvec.HTTPBehaviorCallback {
			t.Fatal("dropped earlier evidence")
		}
	}
	frames := bytes.Repeat(rpcTestFrame(0, rpcTestScalar("ok")), 33)
	d := screenBody(t, cfg, w, testRPCHeader, append(frames, frame...), 0)
	if !d.Alert || d.Evidence.Kind != secvec.HTTPBehaviorCallback || d.Regions.Stats.InputFields != 34 || d.Evidence.Index != 33 {
		t.Fatal("message stream ended prematurely")
	}
	screenBody(t, cfg, w, "Content-Type: application/grpc\r\n", rpcTestFrame(0, nil), 0)
	screenBody(t, cfg, w, "Content-Type: application/grpc+custom\r\n", frame, bad)
	screenBody(t, cfg, w, "Content-Type: application/json; note=grpc\r\n", []byte("{}"), 0)
	for _, media := range []string{"grpc+json", "connect+json", "grpc-web+json"} {
		h := "Content-Type: application/" + media + "; charset=UTF-8\r\n"
		screenBody(t, cfg, w, h, rpcTestFrame(0, []byte("{\"a\":]")), secvec.HTTPJSONFraming)
		d := screenBody(t, cfg, w, h, rpcTestFrame(0, []byte("{\"a\":\"check.oastify.com\"}")), 0)
		if !d.Alert || d.Evidence.Kind != secvec.HTTPBehaviorCallback || d.Regions.Fields[0].Name != "a" {
			t.Fatal("lost JSON message")
		}
	}
}

func TestScreenRPCProtobuf(t *testing.T) {
	_, cfg, w := screenWorker(t)
	const header = "Content-Type: application/protobuf\r\n"
	overflow := append(bytes.Repeat([]byte{0xff}, 9), 2)
	for _, b := range [][]byte{{128}, {1}, {8, 128}, {9, 0, 0}, {10, 4, 1, 2}, {11}, {11, 20}, {12}, {13, 0}, {14}, {15}, append([]byte{8}, overflow...), binary.AppendUvarint(nil, 1<<32), bytes.Repeat([]byte{11}, 33)} {
		screenBody(t, cfg, w, header, b, secvec.HTTPRPCFraming)
	}
	for _, b := range [][]byte{{0x78, 0x01}, {8, 1, 16, 2}, {9, 1, 2, 3, 4, 5, 6, 7, 8}, {13, 1, 2, 3, 4}, {11, 19, 24, 0, 20, 12}, {0x0a, 0}, binary.AppendUvarint([]byte{8}, ^uint64(0))} {
		screenBody(t, cfg, w, header, b, 0)
	}
	opaque := []byte{0, 0xff, 0x12, 0x0a, 'a', 'b'}
	raw := binary.AppendUvarint(nil, (1<<29-1)<<3|2)
	raw = append(binary.AppendUvarint(raw, uint64(len(opaque))), opaque...)
	d := screenBody(t, cfg, w, header, raw, 0)
	if len(d.Regions.Fields) != 1 || d.Regions.Fields[0].Name != "grpc.536870911" || d.Regions.Stats.PayloadBytes != len(opaque) {
		t.Fatal("bytes field changed")
	}
}

func TestScreenRPCTransport(t *testing.T) {
	_, cfg, w := screenWorker(t)
	msg := rpcTestScalar("check.oastify.com")
	frame := rpcTestFrame(0, msg)
	enc := base64.StdEncoding.EncodeToString
	cfg.MaxDecodeBytes = len(frame)
	for i := 1; i < len(frame); i++ {
		b := []byte(enc(frame[:i]) + "\r\n" + enc(frame[i:]))
		d := screenBody(t, cfg, w, testRPCText, b, 0)
		if d.Regions.Stats.DecodedBytes != len(frame) || !d.Alert || d.Evidence.Kind != secvec.HTTPBehaviorCallback {
			t.Fatalf("transport split at %d", i)
		}
	}
	for _, s := range []string{"?", "%%%=", "AAAA=", "AB==", enc(frame) + "?", enc(frame) + "#==="} {
		d := screenBody(t, cfg, w, testRPCText, []byte(s), secvec.HTTPRPCFraming)
		if strings.HasPrefix(s, enc(frame)) && !d.Alert {
			t.Fatal("bad suffix dropped the first frame")
		}
	}
	cfg.MaxDecodeBytes--
	screenBody(t, cfg, w, testRPCText, []byte(enc(frame)), secvec.HTTPRPCFraming|secvec.HTTPBodyDecodeLimit)
	cfg.MaxDecodeBytes = len(msg)
	gz := gzipBytesHelper(t, msg)
	compressed := rpcTestFrame(1, gz)
	for _, h := range []string{testRPCHeader + "grpc-encoding: gzip\r\n", "Connect-Content-Encoding: GZIP\r\nContent-Type: application/connect+proto\r\n"} {
		d := screenBody(t, cfg, w, h, compressed, 0)
		if !d.Alert || d.Regions.Stats.DecodedBytes != len(msg) {
			t.Fatal("lost compressed message")
		}
	}
	for _, enc := range []string{"", "grpc-encoding: identity\r\n", "grpc-encoding: gzip\r\ngrpc-encoding: gzip\r\n", "grpc-encoding: xyz\r\n"} {
		screenBody(t, cfg, w, testRPCHeader+enc, compressed, secvec.HTTPRPCFraming)
	}
	h := testRPCHeader + "grpc-encoding: gzip\r\n"
	screenBody(t, cfg, w, h, rpcTestFrame(1, gz[:len(gz)-1]), secvec.HTTPRPCFraming)
	cfg.MaxDecodeBytes += 2
	d := screenBody(t, cfg, w, h, bytes.Repeat(compressed, 2), secvec.HTTPRPCFraming|secvec.HTTPBodyDecodeLimit)
	if !d.Alert || d.Regions.Stats.DecodedBytes != cfg.MaxDecodeBytes {
		t.Fatal("message decoding budget not enforced")
	}
}

func TestHTTPObfuscatedPackedProtoMarker(t *testing.T) {
	_, cfg, w := screenWorker(t)
	const h = "Content-Type: application/protobuf\r\n"
	base := append(rpcTestScalar("status"), 0x12, 2, 8, 6)
	// A single control byte is still a complete scalar region. Exercise
	// both orderings of an unrelated fixed-width binary field.
	marker := []byte{0x1a, 1, 7}
	fixed := []byte{0x22, 8, 0x0b, 0xc3, 0xa9, 0x2b, 0x09, 0x5a, 0x0a, 0x40}
	numeric := []byte{0x22, 8, '1', '2', '3', '4', '5', '6', 0x01, 0x40}
	for _, b := range [][]byte{marker, append(bytes.Clone(fixed), marker...), append(bytes.Clone(marker), fixed...), append(bytes.Clone(numeric), marker...)} {
		got := screenBody(t, cfg, w, h, append(bytes.Clone(base), b...), 0)
		if got.Alert || got.Review || got.Regions.Stats.PayloadBytes != 7+(len(b)/10)*8 || got.Regions.Stats.InputFields != 2+len(b)/10 {
			t.Errorf("packed marker bytes=%d alert=%t review=%t fields=%d payload=%d", len(b), got.Alert, got.Review, got.Regions.Stats.InputFields, got.Regions.Stats.PayloadBytes)
		}
	}
	for _, other := range [][]byte{{0x22, 1, 0}, {0x22, 1, 1}, {0x22, 3, 'A', 0, 'B'}} {
		got := screenBody(t, cfg, w, h, bytes.Join([][]byte{base, marker, other}, nil), 0)
		if got.Resolution&secvec.HTTPResolvedMetadata != 0 {
			t.Error("second control field was resolved by marker")
		}
	}
	got := screenBody(t, cfg, w, h, bytes.Join([][]byte{base, marker, rpcTestScalar("check.oastify.com")}, nil), 0)
	if !got.Alert || got.Evidence.Kind != secvec.HTTPBehaviorCallback {
		t.Error("lost independent evidence")
	}
	screenBody(t, cfg, w, h, bytes.Join([][]byte{base, marker, {0x2a, 2, 8}}, nil), secvec.HTTPRPCFraming)
}

func TestHTTPObfuscatedPackedRPCNumbers(t *testing.T) {
	_, cfg, w := screenWorker(t)
	const h = "Content-Type: application/protobuf\r\n"
	base := rpcTestScalar("status")
	one := binary.LittleEndian.AppendUint32(nil, math.Float32bits(2.25))
	two := binary.LittleEndian.AppendUint64(nil, math.Float64bits(3))
	other := []byte{0x22, 8, 0x0b, 0xc3, 0xa9, 0x2b, 0x09, 0x5a, 0x0a, 0x40}
	for _, value := range [][]byte{one, two} {
		number := append([]byte{0x1a, byte(len(value))}, value...)
		for _, fields := range [][][]byte{{number}, {other, number}, {number, other}} {
			body := append(bytes.Clone(base), bytes.Join(fields, nil)...)
			got := screenBody(t, cfg, w, h, body, 0)
			if got.Alert || got.Review || got.Incomplete || got.Regions.Stats.InputFields != 1+len(fields) ||
				got.Regions.Stats.PayloadBytes != len("status")+len(value)+(len(fields)-1)*8 {
				t.Errorf("width=%d fields=%d alert=%t review=%t scanned=%d", len(value), len(fields), got.Alert, got.Review, got.Regions.Stats.PayloadBytes)
			}
		}
		for _, extra := range [][]byte{{0x22, 1, 7}, {0x22, 3, 'A', 0, 'B'}, number} {
			for _, parts := range [][][]byte{{base, number, extra}, {base, extra, number}} {
				if got := screenBody(t, cfg, w, h, bytes.Join(parts, nil), 0); got.Resolution&secvec.HTTPResolvedMetadata != 0 {
					t.Errorf("second anomaly resolved at width %d", len(value))
				}
			}
		}
		got := screenBody(t, cfg, w, h, bytes.Join([][]byte{base, number, rpcTestScalar("check.oastify.com")}, nil), 0)
		if !got.Alert || got.Evidence.Kind != secvec.HTTPBehaviorCallback {
			t.Errorf("independent evidence lost at width %d", len(value))
		}
		screenBody(t, cfg, w, h, append(bytes.Clone(base), number[:len(number)-1]...), secvec.HTTPRPCFraming)
	}
}
