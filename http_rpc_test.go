//go:build minirehs_regions

package secvec

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"testing"
)

func rpcTestFrame(flag byte, msg []byte) []byte {
	b := binary.BigEndian.AppendUint32([]byte{flag}, uint32(len(msg)))
	return append(b, msg...)
}

func rpcTestScalar(text string) []byte {
	return append(binary.AppendUvarint([]byte{10}, uint64(len(text))), text...)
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

func TestHTTPObfuscatedProtoTextPreserved(t *testing.T) {
	// Non-printable UTF-8 can still be a perfectly meaningful text field.
	// Preserve it even when it sits inside another validated message.
	_, cfg, w := screenWorker(t)
	for _, v := range []string{"\x01profile notes", "\x01review this field", "\x01查询记录", "\x01keep me", "\x01check.oastify.com"} {
		child := append([]byte{0x08, 1}, rpcTestScalar(v)...)
		msg := rpcTestScalar(string(child))
		got := screenBody(t, cfg, w, "Content-Type: application/protobuf\r\n", msg, 0)
		if got.Regions.Stats.PayloadBytes != len(v) || got.Regions.Stats.InputFields != 1 || got.Regions.Stats.ProtoSkippedBinaryBlobs != 0 {
			t.Errorf("nested text %q was dropped", v)
		}
	}
	for _, s := range []string{"\x09example\x01", "\x0dabc\x01", "\x08\x81\x00"} {
		if isValidProtoSubmessage([]byte(s)) {
			t.Errorf("ambiguous single scalar %q accepted", s)
		}
	}
}
