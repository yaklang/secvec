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

func TestContentProfileLayouts(t *testing.T) {
	raw, err := os.ReadFile("waf-cascade-low-fp.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	if err = json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	method, target, media, body := "POST", "/preview?topic=trees", "text/html", []byte("<p>Notes</p>")
	content, _ := secvec.EmbedWAFContent(method, target, media, body)
	fast, _ := secvec.EmbedFastWAFRequest(method, target, media, body)
	full, _ := secvec.EmbedWAFRequest2x(method, target, media, body)
	for key, features := range map[string][]float32{
		"family": content[:], "fast_accept": append(fast[:], content[:]...), "confirm_boost": append(full[:], content[:]...),
	} {
		model, err := secvec.DecodeWAFRequestModel(bytes.NewReader(doc[key]))
		if err != nil {
			t.Fatal(err)
		}
		want, err := model.PredictFeatures(features)
		if err != nil {
			t.Fatal(err)
		}
		got, err := model.PredictRequest(method, target, media, body)
		if err != nil || got != want {
			t.Fatalf("%s feature mismatch: %+v, %+v, %v", key, got, want, err)
		}
		if _, err = model.PredictFeatures(append(features, 0)); err == nil {
			t.Fatalf("%s accepted another layout", key)
		}
	}
	doc["confirm_boost"] = doc["fast_accept"]
	bad, _ := json.Marshal(doc)
	if _, err = secvec.DecodeWAFCascade(bytes.NewReader(bad)); err == nil {
		t.Fatal("swapped auxiliary view accepted")
	}
	valid, err := os.Open("waf-cascade-low-fp.json")
	if err != nil {
		t.Fatal(err)
	}
	defer valid.Close()
	newModel, err := secvec.DecodeWAFCascade(valid)
	if err != nil {
		t.Fatal(err)
	}
	input := []byte(`{"method":"GET","target":"/catalog?page=2"}`)
	var out bytes.Buffer
	if err := score("waf-cascade-low-fp.json", bytes.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}
	var got secvec.WAFCascadeVerdict
	want, err := newModel.PredictRequest("GET", "/catalog?page=2", "", nil)
	if err != nil || json.Unmarshal(out.Bytes(), &got) != nil || got != want {
		t.Fatalf("content profile CLI/Go mismatch: %+v, %+v", got, want)
	}
}
