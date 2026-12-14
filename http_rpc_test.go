//go:build minirehs_regions

package secvec

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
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
	bad := HTTPRPCFraming
	msg := rpcTestScalar("check.oastify.com")
	frame := rpcTestFrame(0, msg)
	for _, b := range [][]byte{{0}, {1, 2, 3}, {0, 1, 2, 3, 4}, {0, 255, 255, 255, 255}, frame[:len(frame)-1], rpcTestFrame(0x80, nil), rpcTestFrame(0x02, nil), msg} {
		screenBody(t, cfg, w, testRPCHeader, b, bad)
	}
	for _, prefix := range [][]byte{rpcTestFrame(0x02, []byte("unknown")), rpcTestFrame(1, []byte("plain")), rpcTestFrame(0, []byte{0x80})} {
		d := screenBody(t, cfg, w, testRPCHeader, append(prefix, frame...), bad)
		if !d.Alert || d.Evidence.Kind != HTTPBehaviorCallback {
			t.Fatal("dropped evidence after malformed envelope")
		}
	}
	for _, b := range [][]byte{append(frame, 0, 0), rpcTestFrame(0, append(msg, 0))} {
		d := screenBody(t, cfg, w, testRPCHeader, b, bad)
		if !d.Alert || d.Evidence.Kind != HTTPBehaviorCallback {
			t.Fatal("dropped earlier evidence")
		}
	}
	frames := bytes.Repeat(rpcTestFrame(0, rpcTestScalar("ok")), 33)
	d := screenBody(t, cfg, w, testRPCHeader, append(frames, frame...), 0)
	if !d.Alert || d.Evidence.Kind != HTTPBehaviorCallback || d.Regions.Stats.InputFields != 34 || d.Evidence.Index != 33 {
		t.Fatal("message stream ended prematurely")
	}
	screenBody(t, cfg, w, "Content-Type: application/grpc\r\n", rpcTestFrame(0, nil), 0)
	screenBody(t, cfg, w, "Content-Type: application/grpc+custom\r\n", frame, bad)
	screenBody(t, cfg, w, "Content-Type: application/json; note=grpc\r\n", []byte("{}"), 0)
	for _, media := range []string{"grpc+json", "connect+json", "grpc-web+json"} {
		h := "Content-Type: application/" + media + "; charset=UTF-8\r\n"
		screenBody(t, cfg, w, h, rpcTestFrame(0, []byte("{\"a\":]")), HTTPJSONFraming)
		d := screenBody(t, cfg, w, h, rpcTestFrame(0, []byte("{\"a\":\"check.oastify.com\"}")), 0)
		if !d.Alert || d.Evidence.Kind != HTTPBehaviorCallback || d.Regions.Fields[0].Name != "a" {
			t.Fatal("lost JSON message")
		}
	}
}

func TestScreenRPCProtobuf(t *testing.T) {
	_, cfg, w := screenWorker(t)
	const header = "Content-Type: application/protobuf\r\n"
	overflow := append(bytes.Repeat([]byte{0xff}, 9), 2)
	for _, b := range [][]byte{{128}, {1}, {8, 128}, {9, 0, 0}, {10, 4, 1, 2}, {11}, {11, 20}, {12}, {13, 0}, {14}, {15}, append([]byte{8}, overflow...), binary.AppendUvarint(nil, 1<<32), bytes.Repeat([]byte{11}, 33)} {
		screenBody(t, cfg, w, header, b, HTTPRPCFraming)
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
		if d.Regions.Stats.DecodedBytes != len(frame) || !d.Alert || d.Evidence.Kind != HTTPBehaviorCallback {
			t.Fatalf("transport split at %d", i)
		}
	}
	for _, s := range []string{"?", "%%%=", "AAAA=", "AB==", enc(frame) + "?", enc(frame) + "#==="} {
		d := screenBody(t, cfg, w, testRPCText, []byte(s), HTTPRPCFraming)
		if strings.HasPrefix(s, enc(frame)) && !d.Alert {
			t.Fatal("bad suffix dropped the first frame")
		}
	}
	cfg.MaxDecodeBytes--
	screenBody(t, cfg, w, testRPCText, []byte(enc(frame)), HTTPRPCFraming|HTTPBodyDecodeLimit)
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
		screenBody(t, cfg, w, testRPCHeader+enc, compressed, HTTPRPCFraming)
	}
	h := testRPCHeader + "grpc-encoding: gzip\r\n"
	screenBody(t, cfg, w, h, rpcTestFrame(1, gz[:len(gz)-1]), HTTPRPCFraming)
	cfg.MaxDecodeBytes += 2
	d := screenBody(t, cfg, w, h, bytes.Repeat(compressed, 2), HTTPRPCFraming|HTTPBodyDecodeLimit)
	if !d.Alert || d.Regions.Stats.DecodedBytes != cfg.MaxDecodeBytes {
		t.Fatal("message decoding budget not enforced")
	}
}

func FuzzScreenRPCFraming(f *testing.F) {
	for _, b := range [][]byte{{0, 0, 0}, {11, 18, 1, 0, 12}, {0x78, 0x01}, rpcTestFrame(0, []byte{10, 1, 0}), []byte("AAAAAA==AA==")} {
		f.Add(b, uint8(len(b)))
	}
	f.Fuzz(func(t *testing.T, b []byte, size uint8) {
		if len(b) > 4096 {
			t.Skip()
		}
		for _, mode := range []rpcFormat{rpcProto, rpcFramed | rpcProto, rpcText | rpcFramed | rpcProto, rpcJSON | rpcFramed | rpcConnect} {
			limit := int(size) + 1
			var v httpParamViews
			pb := httpParamBatch{regions: &httpRegionBudget{screen: true, decodeBytes: limit, maxFields: 32, maxBytes: 128}, views: &v}
			pb.init()
			n := pb.screenRPC(b, mode, new(httpTokenSketch))
			if n > 32 || len(pb.slots) != n || len(v.fields) != n || pb.regions.used > 128 || pb.stats.DecodedBytes > 2*limit {
				t.Fatalf("inconsistent RPC budget")
			}
			if mode == rpcProto && len(b) <= limit-5 {
				raw := rpcTestFrame(0, b)
				d, tail := decodeRPCText([]byte(base64.StdEncoding.EncodeToString(raw)), limit)
				if d.issue != 0 || len(tail) != 0 || !bytes.Equal(d.data, raw) {
					t.Fatal("Base64 round trip")
				}
			}
		}
	})
}
