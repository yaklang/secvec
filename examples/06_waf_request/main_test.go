package main

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/yaklang/secvec"
)

func TestWAFServingExample(t *testing.T) {
	f, err := os.Open("waf-cascade.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m, err := secvec.DecodeWAFCascade(f)
	if err != nil {
		t.Fatal(err)
	}
	input := []byte("{\"method\":\"GET\",\"target\":\"/catalog?page=2\"}\n")
	var out bytes.Buffer
	if err := score("waf-cascade.json", bytes.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}
	var cli secvec.WAFCascadeVerdict
	if err := json.Unmarshal(out.Bytes(), &cli); err != nil {
		t.Fatal(err)
	}
	want, err := m.PredictRequest("GET", "/catalog?page=2", "", nil)
	if err != nil || cli != want {
		t.Fatalf("Go/CLI disagreement: %+v, %+v, %v", want, cli, err)
	}
	if _, err = m.PredictRequest("BAD METHOD", "/", "", nil); err == nil {
		t.Fatal("invalid request passed the cascade")
	}
}
