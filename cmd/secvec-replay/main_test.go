//go:build minirehs_regions

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/yaklang/secvec"
)

func framed(id uint32, y byte, b string) []byte {
	r := binary.BigEndian.AppendUint32(nil, id)
	r = binary.BigEndian.AppendUint32(append(r, y), uint32(len(b)))
	return append(r, b...)
}

func TestShadowAudit(t *testing.T) {
	for _, flags := range [][]string{
		{"-shadow", "live"}, {"-shadow", "complete", "-mode", "payload"},
		{"-shadow", "complete", "-field-names"}, {"-shadow", "complete", "-selection-probe", "wire"},
		{"-shadow", "unknown", "-source-map"}, {"-shadow", "partial", "-structure", "all"},
	} {
		if _, err := parse(flags, io.Discard); err == nil {
			t.Fatal("accepted", flags)
		}
	}
	for _, input := range []string{"unknown", "complete", "partial"} {
		o, err := parse([]string{"-shadow", input}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		raw := "GET /?private_key=private_test_value HTTP/1.1\r\nHost: private.invalid\r\n\r\n"
		var dst bytes.Buffer
		if err = run(o, bytes.NewReader(append(framed(0, 0, raw), framed(1, 0, "")...)), &dst); err != nil {
			t.Fatal(err)
		}
		for _, token := range []string{"private", "input_sha256", "retained", "candidates"} {
			if bytes.Contains(dst.Bytes(), []byte(token)) {
				t.Fatalf("leaked %q", token)
			}
		}
		dec := json.NewDecoder(&dst)
		var a, b shadowRow
		if dec.Decode(&a) != nil || dec.Decode(&b) != nil || a.Schema != "secvec.shadow.v1" || !a.Shadow.Scored ||
			a.Input != input || a.Shadow.WouldBlock() || a.Incomplete || a.Alert || a.Review ||
			(a.Shadow.Action == secvec.HTTPAllow) != (input == "complete") || !b.Incomplete || !b.Review ||
			b.Shadow.Status&secvec.HTTPStatusIncomplete == 0 || b.Shadow.Scored || b.Shadow.Issues != secvec.HTTPInputMissing {
			t.Fatalf("inconsistent replay %+v %+v", a, b)
		}
	}
}

func TestReplayErrorsAndPayload(t *testing.T) {
	for _, args := range [][]string{{"-mode", "ftp"}, {"-mode", "payload", "-closed"}, {"-mode", "payload", "-dim", "32"}, {"-mode", "payload", "-max-fields", "1"}, {"-closed"}, {"-min-k", "3", "-max-k", "2"}, {"-format", "jsonl"}} {
		if _, e := parse(args, io.Discard); e == nil {
			t.Fatal(args)
		}
	}
	for _, dim := range []string{"64", "128"} {
		o, e := parse([]string{"-mode", "payload", "-dim", dim}, io.Discard)
		if e != nil {
			t.Fatal(e)
		}
		f := framed(1, 0, "example\x00\xfe")
		var b bytes.Buffer
		if e := run(o, bytes.NewReader(append(f, framed(2, 0, "")...)), &b); e != nil {
			t.Fatal(e)
		}
		var first, empty payloadRow
		dec := json.NewDecoder(&b)
		if dec.Decode(&first) != nil || dec.Decode(&empty) != nil || first.PayloadBytes != 9 || first.ID != 1 || first.Mode != "payload" || !empty.Incomplete || !empty.Review || empty.Alert {
			t.Fatal(first, empty)
		}
		for _, bad := range [][]byte{nil, f[:1], f[:9], f[:len(f)-1], append(f, 0), framed(2, 2, "a")} {
			if run(o, bytes.NewReader(bad), io.Discard) == nil {
				t.Fatal("bad frame accepted")
			}
		}
	}
	file := filepath.Join(t.TempDir(), "profile.bin")
	if err := os.WriteFile(file, framed(0, 1, "example"), 0600); err != nil {
		t.Fatal(err)
	}
	o, e := parse([]string{"-closed", "-profile", file}, io.Discard)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := buildProfile(o); e == nil {
		t.Fatal("profile included attack label")
	}
}

func TestMissingRequestKeepsRow(t *testing.T) {
	o, e := parse([]string{"-all-fields", "-input-sha256"}, io.Discard)
	if e != nil {
		t.Fatal(e)
	}
	p := framed(7, 1, "GET /?to=check.oastify.com HTTP/1.1\r\n\r\n")
	p = append(p, framed(8, 0, "")...)
	p = append(p, framed(9, 1, "GET / HTTP/1.1\r\n\r\n")...)
	var buf bytes.Buffer
	if err := run(o, bytes.NewReader(p), &buf); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(&buf)
	var first, missing, last httpRow
	for _, v := range []*httpRow{&first, &missing, &last} {
		if err := dec.Decode(v); err != nil {
			t.Fatal(err)
		}
	}
	if !first.Alert || last.ID != 9 || last.Alert || last.Incomplete || missing.ID != 8 ||
		missing.Alert || !missing.Review || !missing.Incomplete || missing.Issues != uint32(secvec.HTTPInputMissing) ||
		missing.Fields != 0 || missing.K != 0 || missing.Candidates == nil || len(*missing.Candidates) != 0 || len(missing.InputSHA256) != 64 {
		t.Fatal(first, missing, last)
	}
}
