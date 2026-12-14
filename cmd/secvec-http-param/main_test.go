package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"math"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func sample(split, host, path, query string) example {
	return example{Split: split, Request: []byte("GET " + path + "?" + query + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n"),
		Location: secvec.LocQuery, Name: "q", Label: "benign"}
}

func records(examples ...example) *bytes.Buffer {
	var buf bytes.Buffer
	for _, ex := range examples {
		if err := json.NewEncoder(&buf).Encode(ex); err != nil {
			panic(err)
		}
	}
	return &buf
}

func TestExtractOneExplicitField(t *testing.T) {
	ex := sample("calibration", "one.test", "/find", "q=alpha&q=43210&other=foo")
	var out bytes.Buffer
	if err := extract(records(ex), &out); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatal("accepted ambiguous label")
	}
	second := 1
	ex.Occurrence = &second
	ex.Label = "attack"
	if err := extract(records(ex), &out); err != nil {
		t.Fatal(err)
	}
	row := out.Bytes()
	if len(row) != 4+4*secvec.DimPVec2x || !bytes.Equal(row[:4], []byte{1, 1, 0, 0}) {
		t.Fatal("wrong row or sibling labelled")
	}
	fd, view := secvec.DissectHTTPParamsInto(ex.Request, nil, nil)
	for i, p := range fd.Params {
		if p.Value != "43210" {
			continue
		}
		for j, x := range view[i] {
			if math.Float32bits(x) != binary.LittleEndian.Uint32(row[4+4*j:]) {
				t.Fatalf("field dimension %d changed", j)
			}
		}
		return
	}
	t.Fatal("test field not found")
}

func TestExtractIsolation(t *testing.T) {
	train := sample("train", "one.test", "/orders/123456", "q=first")
	for _, tc := range []struct {
		want string
		ex   example
	}{
		{"overlap (host)", sample("validation", "ONE.TEST.:443", "/next", "q=next")},
		{"overlap (route)", sample("validation", "two.test", "/orders/789012", "q=other")},
		{"overlap (value)", sample("calibration", "two.test", "/find", "q=first")},
		{"overlap (value)", sample("validation", "two.test", "/find", "q=f%69rst")},
		{"missing target", sample("train", "one.test", "/view", "other=foo")},
		{"unknown label", sample("test", "one.test", "/view", "q=foo")},
	} {
		var out bytes.Buffer
		if err := extract(records(train, tc.ex), &out); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("wanted %s, got %v", tc.want, err)
		}
	}
	if err := extract(strings.NewReader("{"), new(bytes.Buffer)); err == nil {
		t.Fatal("accepted broken JSON")
	}
}
