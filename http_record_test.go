//go:build minirehs_regions

package secvec

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"unicode/utf8"
)

func exportRecordBytes(b []byte) []byte {
	var out []byte
	for _, c := range b {
		out = utf8.AppendRune(out, rune(c))
	}
	return out
}

func TestRecordProtobufShape(t *testing.T) {
	// The single child's validity can be established deeper than the
	// extraction limit. Invalid nested prefixes must not become fields.
	good, bad := []byte{8, 128, 1, 16, 1}, []byte{8, 128}
	for i := 0; i < 40; i++ {
		good, bad = rpcTestScalar(string(good)), rpcTestScalar(string(bad))
	}
	if !isValidProtoSubmessage(good) || isValidProtoSubmessage(bad) {
		t.Fatal("nested schema check changed")
	}
	if !isValidProtoSubmessage([]byte{11, 10, 1, 'a', 12}) {
		t.Fatal("closed group not recognized")
	}
}

func TestRecordProtobufContract(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	const proto = "Content-Type: application/x-protobuf\r\n"
	const multipart = "Content-Type: multipart/form-data\r\n"
	msg := rpcTestScalar("café")
	body := exportRecordBytes(msg)
	screenBody(t, cfg, w, proto, body, HTTPRPCFraming)
	screenBody(t, cfg, w, multipart, body, HTTPMultipartFraming)
	opts := HTTPFramingOptions{RestoreLatin1Binary: true, ProtobufPart: true}
	w.SetFramingOptions(opts)
	for _, h := range []string{proto, multipart} {
		orig := bytes.Clone(body)
		r := screenBody(t, cfg, w, h, body, 0)
		s := r.Regions.Stats
		if s.RestoredBinaryBytes != len(body) || s.ProtobufPart != (h == multipart) || !s.ProtocolAnomaly() || r.Alert || !bytes.Equal(body, orig) || s.PayloadBytes != len("café") {
			t.Fatal("record coverage", s)
		}
		req := append([]byte("POST / HTTP/1.1\r\n"+h+"\r\n"), body...)
		var m HTTPSourceMap
		_, _, err = d.DetectSourceTraceInto(req, cfg, nil, w, nil, &m)
		if err != nil || !m.Transcoded || m.EntityBytes != len(msg) || len(m.Fields) != 1 || m.Fields[0].Wire != (HTTPFieldSpan{}) || m.Fields[0].Entity.Start != 2 {
			t.Fatal("incorrect record source map", err, m)
		}
		wire := opts
		wire.WireMessage = true
		w.SetFramingOptions(wire)
		r, err = d.DetectInto(append([]byte(fmt.Sprintf("POST / HTTP/1.1\r\n%sContent-Length: %d\r\n\r\n", h, len(body))), body...), cfg, nil, w)
		if err != nil || !r.Incomplete || r.Regions.Stats.RestoredBinaryBytes != 0 || r.Regions.Stats.ProtobufPart {
			t.Fatal("wire reinterpreted", err)
		}
		w.SetFramingOptions(opts)
	}
	// Real UTF-8 must remain in its original coordinate system.
	r := screenBody(t, cfg, w, proto, msg, 0)
	if r.Regions.Stats.RestoredBinaryBytes != 0 || r.Regions.Stats.ProtobufPart {
		t.Fatal("valid message rewritten")
	}
	screenBody(t, cfg, w, proto, append(bytes.Clone(body), 0), HTTPRPCFraming)
	screenBody(t, cfg, w, proto, []byte{10, 1, 0xef, 0xbf, 0xbd}, HTTPRPCFraming)
	screenBody(t, cfg, w, multipart, []byte("item=blue"), HTTPMultipartFraming)
	screenBody(t, cfg, w, "Content-Type: multipart/form-data; boundary=other\r\n", body, HTTPMultipartFraming)
	cfg.MaxDecodeBytes = len(body) - 1
	screenBody(t, cfg, w, proto, body, HTTPRPCFraming)
}

func TestRecordGzipIntegrity(t *testing.T) {
	_, cfg, w := screenWorker(t)
	const h = "Content-Encoding: gzip\r\nContent-Type: text/plain\r\n"
	zipped := gzipBytesHelper(t, []byte("multilingual order"))
	body := exportRecordBytes(zipped)
	screenBody(t, cfg, w, h, body, HTTPContentCoding)
	w.SetFramingOptions(HTTPFramingOptions{RestoreLatin1Binary: true})
	r := screenBody(t, cfg, w, h, body, 0)
	if !r.Regions.Stats.ProtocolAnomaly() || r.Regions.Stats.RestoredBinaryBytes != len(body) || r.Regions.Stats.DecodedBytes != len("multilingual order") {
		t.Fatal("missing export metadata")
	}
	limited := cfg
	limited.MaxDecodeBytes = 128
	large := gzipBytesHelper(t, bytes.Repeat([]byte{'a'}, 4096))
	r = screenBody(t, limited, w, h, exportRecordBytes(large), HTTPContentCoding|HTTPBodyDecodeLimit)
	if r.Regions.Stats.RestoredBinaryBytes != 0 || r.Regions.Stats.DecodedBytes != 0 {
		t.Fatal("unverified prefix presented as a recovered stream")
	}
	zipped[len(zipped)-8] ^= 1
	r = screenBody(t, cfg, w, h, exportRecordBytes(zipped), HTTPContentCoding)
	if r.Regions.Stats.RestoredBinaryBytes != 0 || r.Regions.Stats.DecodedBytes != 0 {
		t.Fatal("bad gzip checksum accepted")
	}
}

func TestRecordPlanIsolation(t *testing.T) {
	c, err := ReconstructedHTTPConfig(7, 8<<20)
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewHTTPPlanWithBulkLimit(c, 1)
	if err != nil {
		t.Fatal(err)
	}
	var w HTTPWorker
	defer w.Close()
	msg := append(rpcTestScalar("café"), rpcTestScalar("check.oastify.com")...)
	for _, b := range [][]byte{exportRecordBytes(msg), msg} {
		raw := append([]byte("POST / HTTP/1.1\r\nContent-Type: multipart/form-data\r\n\r\n"), b...)
		o, err := w.Inspect(context.Background(), p, raw, HTTPShadowOptions{Input: HTTPInputComplete})
		if err != nil || !o.Ran || !o.Alert || o.Stats.Incomplete || !o.Stats.ProtobufPart || o.Stats.InputFields != 2 {
			t.Fatal("lost evidence in the second field", err, o)
		}
		o, err = w.Inspect(context.Background(), p, raw, HTTPShadowOptions{Input: HTTPInputUnknown})
		if err != nil || o.Advice.Status&HTTPStatusUnknownContext == 0 || o.Advice.Action != HTTPObserve {
			t.Fatal("missing capture contract", err, o)
		}
		o, err = w.Inspect(context.Background(), p, raw, HTTPShadowOptions{Input: HTTPInputPartial})
		if err != nil || o.Advice.Action != HTTPReview || o.Advice.Status&HTTPStatusIncomplete == 0 {
			t.Fatal("partial input cleared by export recovery", err, o)
		}
	}
	c.Representation = HTTPWire1
	if _, err = NewHTTPPlan(c); err == nil {
		t.Fatal("record recovery enabled on a wire plan")
	}
	if _, err = ReconstructedHTTPConfig(0, 2<<20); err == nil {
		t.Fatal("missing version")
	}
}
