package secvec_test

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func assertNoGroupLeak(t *testing.T, name string, train, holdout []secvec.Sample) {
	t.Helper()
	inTrain := make(map[string]bool)
	for _, s := range train {
		if s.GroupKey == "" {
			t.Fatalf("%s: train sample %q has empty GroupKey", name, s.Label)
		}
		inTrain[s.GroupKey] = true
	}
	for _, s := range holdout {
		if s.GroupKey == "" {
			t.Fatalf("%s: holdout sample %q has empty GroupKey", name, s.Label)
		}
		if inTrain[s.GroupKey] {
			t.Fatalf("%s: GroupKey %q leaked into both train and holdout", name, s.GroupKey)
		}
	}
}

// assertSameSamples verifies two splits are byte-identical at the Sample level (label, vector,
// hard-negative flag and group key), i.e. externalizing the corpus changed no training input.
func assertSameSamples(t *testing.T, name string, want, got []secvec.Sample) {
	t.Helper()
	if len(want) != len(got) {
		t.Fatalf("%s: sample count mismatch: builtin=%d disk=%d", name, len(want), len(got))
	}
	for i := range want {
		w, g := want[i], got[i]
		if w.Label != g.Label || w.IsHardNegative != g.IsHardNegative || w.GroupKey != g.GroupKey {
			t.Fatalf("%s[%d]: metadata mismatch: builtin={%s hn=%v gk=%s} disk={%s hn=%v gk=%s}",
				name, i, w.Label, w.IsHardNegative, w.GroupKey, g.Label, g.IsHardNegative, g.GroupKey)
		}
		if !reflect.DeepEqual(w.VecSlice, g.VecSlice) {
			t.Fatalf("%s[%d] (%s): vector mismatch between builtin and disk dataset", name, i, w.Label)
		}
	}
}

func TestDatasetDiskMatchesBuiltinSamples(t *testing.T) {
	opts := secvec.DatasetLoadOptions{ExpandVariants: true}
	pTrain, pHold, err := secvec.LoadPayloadDataset(filepath.Join("datasets", "payload"), opts)
	if err != nil {
		t.Fatal(err)
	}
	bpTrain, bpHold := secvec.BuildPayloadBenchmarkDataset()
	assertSameSamples(t, "payload-train", bpTrain, pTrain)
	assertSameSamples(t, "payload-holdout", bpHold, pHold)
	assertNoGroupLeak(t, "payload", pTrain, pHold)
	if got := secvec.BuildBuiltinPayloadCorpus(); len(got) != len(bpTrain) {
		t.Fatalf("BuildBuiltinPayloadCorpus len=%d, want %d", len(got), len(bpTrain))
	}

	reqT, reqH, respT, respH, tfcT, tfcH, err := secvec.LoadFlowDataset(filepath.Join("datasets", "flow"), opts)
	if err != nil {
		t.Fatal(err)
	}
	breqT, breqH, brespT, brespH, btfcT, btfcH := secvec.BuildFlowBenchmarkDataset()
	assertSameSamples(t, "flow-req-train", breqT, reqT)
	assertSameSamples(t, "flow-req-holdout", breqH, reqH)
	assertSameSamples(t, "flow-resp-train", brespT, respT)
	assertSameSamples(t, "flow-resp-holdout", brespH, respH)
	assertSameSamples(t, "flow-tfc-train", btfcT, tfcT)
	assertSameSamples(t, "flow-tfc-holdout", btfcH, tfcH)
	assertNoGroupLeak(t, "req", reqT, reqH)
	assertNoGroupLeak(t, "resp", respT, respH)
	assertNoGroupLeak(t, "tfc", tfcT, tfcH)

	brqT, brsT, btfT := secvec.BuildBuiltinFlowCorpora()
	if len(brqT) != len(breqT) || len(brsT) != len(brespT) || len(btfT) != len(btfcT) {
		t.Fatalf("BuildBuiltinFlowCorpora size mismatch")
	}

	wT, wH, err := secvec.LoadWireDataset(filepath.Join("datasets", "wire"), opts)
	if err != nil {
		t.Fatal(err)
	}
	bwT, bwH := secvec.BuildWireBenchmarkDataset()
	assertSameSamples(t, "wire-train", bwT, wT)
	assertSameSamples(t, "wire-holdout", bwH, wH)
	assertNoGroupLeak(t, "wire", wT, wH)
}

// TestBuiltinDatasetCoversAllClasses guards against dropping a whole attack/benign class (or its
// hard negatives) while editing the JSONL corpus.
func TestBuiltinDatasetCoversAllClasses(t *testing.T) {
	train, holdout := secvec.BuildPayloadBenchmarkDataset()
	seen := make(map[string]bool)
	seenHard := make(map[string]bool)
	for _, s := range append(append([]secvec.Sample{}, train...), holdout...) {
		seen[s.Label] = true
		if s.IsHardNegative {
			seenHard[s.Label] = true
		}
	}
	for _, cls := range append(secvec.AllAttackPayloadClasses(), secvec.AllBenignPayloadClasses()...) {
		if !seen[cls] {
			t.Errorf("payload dataset is missing class %q", cls)
		}
	}
	for _, cls := range []string{
		secvec.ClassBenignCodeJS, secvec.ClassBenignMarkupDoc,
		secvec.ClassBenignRegexRule, secvec.ClassBenignConfigLog,
	} {
		if !seenHard[cls] {
			t.Errorf("payload dataset is missing hard negatives for class %q", cls)
		}
	}

	wireSeen := make(map[string]bool)
	wTrain, wHold := secvec.BuildWireBenchmarkDataset()
	for _, s := range append(append([]secvec.Sample{}, wTrain...), wHold...) {
		wireSeen[s.Label] = true
	}
	for _, cls := range []string{
		secvec.WireNormal, secvec.WireFragmentBypass, secvec.WireC2Beacon,
		secvec.WireDNSTunnel, secvec.WireSlowDoS, secvec.WireRawProtoExploit,
		secvec.WireReconSweep, secvec.WireHighFreqFuzzer, secvec.WireAIAgentSession,
	} {
		if !wireSeen[cls] {
			t.Errorf("wire dataset is missing class %q", cls)
		}
	}
}

func TestLoadExistingExamplePayloadJSONL(t *testing.T) {
	train, holdout, err := secvec.LoadPayloadDataset(
		filepath.Join("examples", "datasets", "payloads_hackskills_patt.jsonl"),
		secvec.DatasetLoadOptions{ExpandVariants: false},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(train)+len(holdout) == 0 {
		t.Fatal("expected samples from examples/datasets/payloads_hackskills_patt.jsonl")
	}
	assertNoGroupLeak(t, "hackskills", train, holdout)
}

func TestDatasetAutoSplitKeepsGroupTogether(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "custom.jsonl")
	var b strings.Builder
	for i := 0; i < 12; i++ {
		group := fmt.Sprintf("family-%d", i/3) // 3 records per family
		b.WriteString(fmt.Sprintf(
			`{"id":"row-%02d","label":"CustomCategory","payload":"value-%d","group_key":%q}`+"\n",
			i, i, group))
	}
	if err := os.WriteFile(p, []byte(b.String()), 0644); err != nil {
		t.Fatal(err)
	}
	train, holdout, err := secvec.LoadPayloadDataset(p, secvec.DatasetLoadOptions{
		ExpandVariants: false,
		HoldoutModulo:  4,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(train)+len(holdout) != 12 {
		t.Fatalf("expected 12 samples, got %d", len(train)+len(holdout))
	}
	if len(holdout) != 3 {
		t.Fatalf("expected one family (3 samples) in holdout, got %d", len(holdout))
	}
	assertNoGroupLeak(t, "auto-split", train, holdout)

	// Explicitly assigning one group to both splits must be rejected.
	conflict := filepath.Join(dir, "conflict.jsonl")
	lines := `{"id":"a","label":"X","payload":"a","group_key":"g1","split":"train"}
{"id":"b","label":"X","payload":"b","group_key":"g1","split":"holdout"}
`
	if err := os.WriteFile(conflict, []byte(lines), 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := secvec.LoadPayloadDataset(conflict, secvec.DatasetLoadOptions{}); err == nil {
		t.Fatal("expected group_key split conflict error")
	} else if !strings.Contains(err.Error(), "group_key") {
		t.Fatalf("unexpected conflict error: %v", err)
	}
}

func TestDatasetPayloadHexAndComments(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "binary.jsonl")
	raw := []byte{0xac, 0xed, 0x00, 0x05, 0x73, 0x72}
	lines := "# a comment line is skipped\n" +
		"// another comment style\n" +
		"\n" +
		fmt.Sprintf(`{"id":"bin-1","label":%q,"payload_hex":%q,"split":"train","group_key":"bin-1"}`+"\n",
			secvec.ClassDeserialization, hex.EncodeToString(raw))
	if err := os.WriteFile(p, []byte(lines), 0644); err != nil {
		t.Fatal(err)
	}
	train, holdout, err := secvec.LoadPayloadDataset(p, secvec.DatasetLoadOptions{ExpandVariants: false})
	if err != nil {
		t.Fatal(err)
	}
	if len(train) != 1 || len(holdout) != 0 {
		t.Fatalf("unexpected split sizes: train=%d holdout=%d", len(train), len(holdout))
	}
	want := secvec.EmbedPayload4xString(string(raw))
	if !reflect.DeepEqual(train[0].VecSlice, want[:]) {
		t.Fatal("payload_hex did not decode to the same binary payload vector")
	}

	bad := filepath.Join(dir, "bad.jsonl")
	if err := os.WriteFile(bad, []byte(`{"label":"AtkSQLi"}`+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := secvec.LoadPayloadDataset(bad, secvec.DatasetLoadOptions{}); err == nil {
		t.Fatal("expected missing payload error")
	}
}

func TestLoadCustomDatasetAndTrain(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "custom.jsonl")
	var b strings.Builder
	for i := 0; i < 8; i++ {
		label := "CustomAlpha"
		payload := fmt.Sprintf("alpha_value_%d", i)
		if i%2 == 1 {
			label = "CustomBeta"
			payload = fmt.Sprintf("beta<<payload>>_%d", i)
		}
		b.WriteString(fmt.Sprintf(
			`{"id":"tr-%02d","label":%q,"payload":%q,"split":"train","group_key":"tr-%02d"}`+"\n",
			i, label, payload, i))
	}
	for i := 0; i < 4; i++ {
		label := "CustomAlpha"
		payload := fmt.Sprintf("alpha_hold_%d", i)
		if i%2 == 1 {
			label = "CustomBeta"
			payload = fmt.Sprintf("beta_hold_%d", i)
		}
		b.WriteString(fmt.Sprintf(
			`{"id":"ho-%02d","label":%q,"payload":%q,"split":"holdout","group_key":"ho-%02d"}`+"\n",
			i, label, payload, i))
	}
	if err := os.WriteFile(p, []byte(b.String()), 0644); err != nil {
		t.Fatal(err)
	}

	train, holdout, err := secvec.LoadPayloadDataset(p, secvec.DatasetLoadOptions{ExpandVariants: false})
	if err != nil {
		t.Fatal(err)
	}
	if len(train) != 8 || len(holdout) != 4 {
		t.Fatalf("unexpected split sizes: train=%d holdout=%d", len(train), len(holdout))
	}
	assertNoGroupLeak(t, "custom", train, holdout)

	cfg := secvec.DefaultTrainConfig(secvec.SpacePayload)
	cfg.InputDim = secvec.DimPVec
	cfg.HiddenDim = 16
	cfg.Epochs = 6
	cfg.BatchSize = 4
	m, err := secvec.Train(train, cfg)
	if err != nil {
		t.Fatalf("Train on custom dataset: %v", err)
	}
	if m == nil {
		t.Fatal("nil model returned")
	}
	v := secvec.EmbedPayload4xString("beta<<payload>>_1")
	if got := m.PredictSlice(v[:]); got.Label == "" {
		t.Fatal("trained custom model returned empty prediction label")
	}
}

func TestDatasetSingleFileAndDirectoryLoadingMatch(t *testing.T) {
	opts := secvec.DatasetLoadOptions{ExpandVariants: true}
	dirTrain, dirHold, err := secvec.LoadPayloadDataset(filepath.Join("datasets", "payload"), opts)
	if err != nil {
		t.Fatal(err)
	}
	var fileTrain, fileHold []secvec.Sample
	for _, name := range []string{"attacks.jsonl", "benign.jsonl"} {
		tr, ho, err := secvec.LoadPayloadDataset(filepath.Join("datasets", "payload", name), opts)
		if err != nil {
			t.Fatal(err)
		}
		fileTrain = append(fileTrain, tr...)
		fileHold = append(fileHold, ho...)
	}
	assertSameSamples(t, "payload-single-file-train", dirTrain, fileTrain)
	assertSameSamples(t, "payload-single-file-holdout", dirHold, fileHold)
}

func TestDatasetRepeatExpansion(t *testing.T) {
	dir := t.TempDir()
	flowPath := filepath.Join(dir, "flow.jsonl")
	flowLine := `{"id":"flow-r","label":"f","split":"train","req":"GET /item/%d?q=%2e HTTP/1.1\r\nHost: x.example.com\r\n\r\n","resp":"HTTP/1.1 200 OK\r\n\r\nok","req_class":"ReqDataQuery","resp_class":"RespNormalAPI","tfc_class":"TfcNormalUser","repeat":3}` + "\n"
	if err := os.WriteFile(flowPath, []byte(flowLine), 0644); err != nil {
		t.Fatal(err)
	}
	reqT, reqH, respT, respH, tfcT, tfcH, err := secvec.LoadFlowDataset(flowPath, secvec.DatasetLoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(reqT) != 6 || len(respT) != 3 || len(tfcT) != 3 || len(reqH)+len(respH)+len(tfcH) != 0 {
		t.Fatalf("unexpected repeat counts: req=%d/%d resp=%d/%d tfc=%d/%d",
			len(reqT), len(reqH), len(respT), len(respH), len(tfcT), len(tfcH))
	}
	// %d must be expanded per repetition while URL-escaped %2e stays untouched.
	want := secvec.EmbedHTTP2x([]byte("GET /item/2?q=%2e HTTP/1.1\r\nHost: x.example.com\r\n\r\n"),
		[]byte("HTTP/1.1 200 OK\r\n\r\nok"), secvec.FlowMeta{LatencyMs: 4})
	if !reflect.DeepEqual(respT[1].VecSlice, want[:]) {
		t.Fatal("repeat expansion did not match deterministic seq placeholder substitution")
	}

	wirePath := filepath.Join(dir, "wire.jsonl")
	wireLine := `{"id":"wire-r","label":"WireNormal","split":"train","wire":{"dst_port":443},"repeat":2,"jitter_ms":5}` + "\n"
	if err := os.WriteFile(wirePath, []byte(wireLine), 0644); err != nil {
		t.Fatal(err)
	}
	wT, wH, err := secvec.LoadWireDataset(wirePath, secvec.DatasetLoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(wT) != 2 || len(wH) != 0 {
		t.Fatalf("unexpected wire repeat counts: train=%d holdout=%d", len(wT), len(wH))
	}
}

func TestWireInputJSONRoundTrip(t *testing.T) {
	original := &secvec.WireInput{
		IsUDP:      true,
		DstPort:    8443,
		RawPayload: []byte("POST /x HTTP/1.1\r\nHost: a.example.com\r\n\r\n"),
		Packets: []secvec.WirePacket{
			{Dir: secvec.DirClientToServer, PayloadLen: 12, TCPFlags: secvec.TCPFlagPSH | secvec.TCPFlagACK, WinSize: 4096, IATMs: 3.5, IsRetrans: true},
			{Dir: secvec.DirServerToClient, PayloadLen: 0, TCPFlags: secvec.TCPFlagRST | secvec.TCPFlagACK},
		},
		TLS: &secvec.TLSInfo{
			Present: true, Version: 0x0304, CipherCount: 17, HasWeakCipher: true, ExtensionCount: 15,
			HasGREASE: true, ALPN: "h2", SNI: "a.example.com", HTTPDeclaredHost: "b.example.com", SelfSignedOrBad: true,
		},
		DNS: &secvec.DNSInfo{QName: "4f9a.exfil.example.net", QType: "TXT", AnswerBytes: 312},
		Session: &secvec.SessionInfo{
			DurationMs: 2500, ReqCount: 130, UniquePathCount: 3, Status4xxCount: 72, Status5xxCount: 28,
			PostReqCount: 78, AuthFailStreak: 4, StaticAssetCount: 2, ParamMutationRate: 0.94,
			DistinctAttackVectors: 3, ClaimedBrowserUA: true, IncompleteHeaders: true,
			RequestIATMs: []float64{16, 19, 15}, FollowedHiddenClue: true,
		},
	}

	blob, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(blob), "raw_payload_text") {
		t.Fatalf("UTF-8 raw payload should be emitted as raw_payload_text: %s", blob)
	}
	var decoded secvec.WireInput
	if err := json.Unmarshal(blob, &decoded); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(original, &decoded) {
		t.Fatalf("WireInput JSON round trip lost fields:\n got=%+v\nwant=%+v", decoded, *original)
	}

	// Binary (non-UTF-8) streams must round-trip through raw_payload_hex.
	binWire := &secvec.WireInput{DstPort: 8080, RawPayload: []byte{0x4a, 0x52, 0x4d, 0x49, 0x00, 0xac, 0xed, 0x00, 0x05}}
	blob, err = json.Marshal(binWire)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(blob), "raw_payload_hex") {
		t.Fatalf("binary raw payload should be emitted as raw_payload_hex: %s", blob)
	}
	decoded = secvec.WireInput{}
	if err := json.Unmarshal(blob, &decoded); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(binWire, &decoded) {
		t.Fatalf("binary raw payload round trip mismatch: got=%v want=%v", decoded.RawPayload, binWire.RawPayload)
	}

	// Base64 raw_payload remains accepted for backward compatibility with earlier JSONL files.
	var b64 secvec.WireInput
	if err := json.Unmarshal([]byte(`{"dst_port":6379,"raw_payload":"KjMNCiQ2DQpDT05GSUc="}`), &b64); err != nil {
		t.Fatal(err)
	}
	if string(b64.RawPayload) != "*3\r\n$6\r\nCONFIG" {
		t.Fatalf("base64 raw_payload decoded to %q", b64.RawPayload)
	}
}

// TestWireDatasetJSONNoFieldLoss re-encodes every embedded wire record and verifies that decoding
// it back reproduces the identical WireInput (so no upstream telemetry field is silently dropped).
func TestWireDatasetJSONNoFieldLoss(t *testing.T) {
	files := []string{
		filepath.Join("datasets", "wire", "wire_scenarios.jsonl"),
	}
	seen := 0
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for lineNo, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
				continue
			}
			var rec secvec.WireRecord
			if err := json.Unmarshal([]byte(line), &rec); err != nil {
				t.Fatalf("%s:%d: %v", name, lineNo+1, err)
			}
			if rec.Wire == nil {
				t.Fatalf("%s:%d: wire payload missing", name, lineNo+1)
			}
			blob, err := json.Marshal(rec)
			if err != nil {
				t.Fatal(err)
			}
			var again secvec.WireRecord
			if err := json.Unmarshal(blob, &again); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(rec, again) {
				t.Fatalf("%s:%d: wire record JSON round trip lost fields", name, lineNo+1)
			}
			seen++
		}
	}
	if seen < 100 {
		t.Fatalf("expected the wire corpus to contain many records, got %d", seen)
	}
}
