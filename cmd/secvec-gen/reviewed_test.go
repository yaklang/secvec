package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func corpusFile(t *testing.T, rows ...externalOODTrainEntry) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "examples.jsonl")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	enc := json.NewEncoder(f)
	for _, row := range rows {
		if err := enc.Encode(row); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReviewedSplits(t *testing.T) {
	train := externalOODTrainEntry{Split: "train", Source: "independent-a", Payload: "packing notes for the south warehouse", Label: secvec.ClassBenignNaturalText}
	cal := externalOODTrainEntry{Split: "calibration", Source: "independent-b", Payload: "specification for item 7732 category blue", Label: secvec.ClassBenignNaturalText}
	dup := train
	dup.Payload = "packing%20notes%20for%20the%20south%20warehouse"
	corpus := corpusFile(t, train, dup, cal)
	selected, validation, err := loadReviewedCorpus(corpus, nil, nil, nil)
	if err != nil || len(selected) != 1 || len(validation) != 1 || selected[0].GroupKey != train.Source || validation[0].GroupKey != cal.Source {
		t.Fatalf("selected=%d validation=%d err=%v", len(selected), len(validation), err)
	}
	otherOutcome := cal
	otherOutcome.Label = secvec.ClassPromptInjection
	_, observations, err := loadReviewedCorpus(corpusFile(t, cal, cal, otherOutcome), nil, nil, nil)
	if err != nil || len(observations) != 3 {
		t.Fatalf("calibration must preserve observed frequencies: %d, %v", len(observations), err)
	}
	reviewedPositive := train
	reviewedPositive.Label = secvec.ClassPromptInjection
	pos, _, err := loadReviewedCorpus(corpusFile(t, reviewedPositive), nil, nil, nil)
	if err != nil || len(pos) != 1 || pos[0].Label != reviewedPositive.Label {
		t.Fatalf("independent label was filtered by its feature signature: %v", err)
	}
	// Previously accepted training records should keep their existing weight.
	selectedAgain, _, err := loadReviewedCorpus(corpus, nil, selected, nil)
	if err != nil || len(selectedAgain) != 0 {
		t.Fatalf("training duplicates: %d, %v", len(selectedAgain), err)
	}
	if _, _, err := loadReviewedCorpus(corpus, nil, validation, nil); err == nil {
		t.Fatal("calibration input appeared in fitted samples")
	}
	if _, _, err := loadReviewedCorpus(corpus, nil, nil, selected); err == nil {
		t.Fatal("reviewed input appeared in the built-in holdout")
	}
	if _, _, err := loadReviewedCorpus(corpus, nil, []secvec.Sample{{GroupKey: cal.Source}}, nil); err == nil {
		t.Fatal("calibration source appeared in training with another input")
	}
	if _, _, err := loadReviewedCorpus(corpus, nil, nil, []secvec.Sample{{GroupKey: train.Source}}); err == nil {
		t.Fatal("reviewed source appeared in the built-in holdout with another input")
	}
	for _, change := range []func(*externalOODTrainEntry){
		func(r *externalOODTrainEntry) { r.Source = train.Source },
		func(r *externalOODTrainEntry) { r.Payload = dup.Payload },
		func(r *externalOODTrainEntry) { r.Split = "test" },
		func(r *externalOODTrainEntry) { r.Label = secvec.ClassUnknownUnclassified },
		func(r *externalOODTrainEntry) { r.Source = "" },
	} {
		other := cal
		change(&other)
		if _, _, err := loadReviewedCorpus(corpusFile(t, train, other), nil, nil, nil); err == nil {
			t.Fatalf("accepted invalid row: %+v", other)
		}
	}
	conflict := train
	conflict.Label = secvec.ClassBenignURIPath
	if _, _, err := loadReviewedCorpus(corpusFile(t, train, conflict), nil, nil, nil); err == nil {
		t.Fatal("accepted conflicting reviewed labels")
	}
	for _, ref := range []externalOODTrainEntry{
		{Split: "wild_train", Source: cal.Source, Payload: "different sample"},
		{Split: "wild_train", Source: "other", Payload: cal.Payload},
		{Split: "wild_holdout", Source: "held-out-source", Payload: dup.Payload},
	} {
		if _, _, err := loadReviewedCorpus(corpus, []string{corpusFile(t, ref)}, nil, nil); err == nil {
			t.Fatal("accepted reference overlap", ref.Split)
		}
	}
}

func TestReviewedInputCannotShareVectorWithWildHoldout(t *testing.T) {
	// These distinct numeric scalars currently map to the same 128d model input.
	a := externalOODTrainEntry{Split: "train", Source: "receipts", Payload: "5", Label: secvec.ClassBenignNumeric}
	b := externalOODTrainEntry{Split: "wild_holdout", Source: "manifests", Payload: "9", Label: secvec.ClassBenignNumeric}
	if secvec.EmbedPayload2xString(a.Payload) != secvec.EmbedPayload2xString(b.Payload) {
		t.Fatal("fixture needs distinct text with equal model inputs")
	}
	if _, _, err := loadReviewedCorpus(corpusFile(t, a), []string{corpusFile(t, b)}, nil, nil); err == nil {
		t.Fatal("accepted model input shared with the wild holdout")
	}
}

func TestExtraCorpusHonorsSplitsAndReadErrors(t *testing.T) {
	row := externalOODTrainEntry{Source: "receiving", Payload: "The dispatch desk has confirmed the weekly shipment.", Label: secvec.ClassBenignNaturalText}
	test := row
	test.Split = "wild_holdout"
	test.Source = "test"
	test.Payload = "Held-out dispatch note for Wednesday."
	selected, raw, kept, err := loadExtraCorpusParallel(corpusFile(t, row, test), 10)
	if err != nil || len(selected) != 1 || raw != 1 || kept != 1 || selected[0].GroupKey != "receiving" {
		t.Fatalf("raw=%d kept=%d selected=%d err=%v", raw, kept, len(selected), err)
	}
	path := corpusFile(t, row)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.WriteString("{invalid\n"); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{path, path + ".missing", corpusFile(t, test)} {
		if _, _, _, err := loadExtraCorpusParallel(bad, 10); err == nil {
			t.Fatal("silently accepted unusable corpus", bad)
		}
	}
}

func TestSourceCaps(t *testing.T) {
	if sourceGroup("polymorphic:github:Example/Project/file") != sourceGroup("gh:example/project/another#mut") {
		t.Fatal("mirrors of one repository must use the same source")
	}
	var list []secvec.Sample
	for i := 0; i < 100; i++ {
		list = append(list, secvec.Sample{Label: "class", GroupKey: "large"})
	}
	for _, k := range []string{"small-a", "small-b", "small-c"} {
		list = append(list, secvec.Sample{Label: "class", GroupKey: k})
	}
	rows := map[string][]secvec.Sample{"class": list}
	for _, limit := range []int{1, 3, 4, 12, 100, 103, 0} {
		got := capTrainingClasses(rows, limit)
		n := limit
		if n <= 0 {
			n = len(list)
		}
		if len(got) != n || !reflect.DeepEqual(got, capTrainingClasses(rows, limit)) {
			t.Fatalf("cap=%d rows=%d or non-deterministic selection", limit, len(got))
		}
		sources := map[string]int{}
		for _, s := range got {
			sources[s.GroupKey]++
		}
		want := n
		if want > 4 {
			want = 4
		}
		if len(sources) != want {
			t.Fatalf("cap=%d source counts=%v", limit, sources)
		}
		for _, key := range []string{"small-a", "small-b", "small-c"} {
			if sources[key] > 1 {
				t.Fatal("oversampled source", key)
			}
		}
	}
}

func TestCrawlerIdentityPublisherHoldout(t *testing.T) {
	dir := filepath.Join("..", "..", "examples", "datasets")
	trainPath := filepath.Join(dir, "crawler_identity_train.jsonl")
	holdPath := filepath.Join(dir, "crawler_identity_holdout.jsonl")
	train, _, err := loadReviewedCorpus(trainPath, []string{holdPath}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[secvec.PVec2x]bool)
	trainLabels := make(map[string]bool)
	for _, sample := range train {
		trainLabels[sample.Label] = true
		seen[input128(sample)] = true
	}
	holdLabels := make(map[string]bool)
	err = scanCorpus(holdPath, func(row externalOODTrainEntry) error {
		if row.Split != "wild_holdout" || row.Source == "" || row.Payload == "" {
			t.Fatalf("incomplete holdout row %s", row.ID)
		}
		v := secvec.EmbedPayload2xString(row.Payload)
		if seen[v] {
			t.Fatalf("reused model input in %s", row.ID)
		}
		seen[v], holdLabels[row.Label] = true, true
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{secvec.ClassReconScanner, secvec.ClassBenignCrawlerBot} {
		if !trainLabels[label] || !holdLabels[label] {
			t.Errorf("missing %s in a publisher split", label)
		}
	}
}

func TestFlowCorpusRouteGroupIsolation(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "flows.jsonl")
	rows := []externalFlowEntry{
		{
			ID: "f1", RouteGroup: "rg_train_1", Split: "train",
			RawReq:    "GET /api/v1/orders?page=1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
			RawResp:   "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}",
			LatencyMs: 12, ReqClass: secvec.ReqDataQuery, RespClass: secvec.RespNormalAPI, TfcClass: secvec.TfcNormalAPIClient,
		},
		{
			ID: "f2", RouteGroup: "rg_hold_1", Split: "holdout",
			RawReq:    "GET /.env HTTP/1.1\r\nHost: target.example.com\r\nUser-Agent: nuclei/3.2\r\n\r\n",
			RawResp:   "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\n\r\nNot Found",
			LatencyMs: 4, ReqClass: secvec.ReqDebugMetadata, RespClass: secvec.RespBizError, TfcClass: secvec.TfcReconScan,
		},
	}
	f, err := os.Create(validPath)
	if err != nil {
		t.Fatal(err)
	}
	enc := json.NewEncoder(f)
	for _, r := range rows {
		if err := enc.Encode(r); err != nil {
			t.Fatal(err)
		}
	}
	_ = f.Close()

	reqTr, reqHo, respTr, respHo, tfcTr, _, tfcHo, err := loadFlowCorpusParallel(validPath)
	if err != nil {
		t.Fatalf("loadFlowCorpusParallel valid: %v", err)
	}
	if len(reqTr) != 2 || len(reqHo) != 2 || len(respTr) != 1 || len(respHo) != 1 || len(tfcTr) != 1 || len(tfcHo) != 1 {
		t.Fatalf("unexpected sample counts: req=%d/%d resp=%d/%d tfc=%d/%d",
			len(reqTr), len(reqHo), len(respTr), len(respHo), len(tfcTr), len(tfcHo))
	}

	// Leaking the same route_group across train and holdout MUST fail
	leakPath := filepath.Join(dir, "leak.jsonl")
	rows[1].RouteGroup = "rg_train_1"
	lf, err := os.Create(leakPath)
	if err != nil {
		t.Fatal(err)
	}
	lenc := json.NewEncoder(lf)
	for _, r := range rows {
		_ = lenc.Encode(r)
	}
	_ = lf.Close()
	if _, _, _, _, _, _, _, err := loadFlowCorpusParallel(leakPath); err == nil {
		t.Fatal("expected error on route_group leakage across train and holdout")
	}
}

func TestEchoChamberZeroPrimBypassAndWireIsolation(t *testing.T) {
	// 1. Unverified attack row lacking existing white-box dominant feature is rejected by loadExtraCorpusParallel,
	//    while dual-judge (>=0.95) or explicitly verified zero-primitive evasion is admitted!
	evasionPayload := "custom_proto_frame={op:exec_slot_9,arg:\"stage2_loader_payload_block\"}"
	unverified := externalOODTrainEntry{
		ID:      "z1",
		Source:  "novel_feed",
		Split:   "train",
		Label:   secvec.ClassDeserialization,
		Payload: evasionPayload,
	}
	if _, _, _, err := loadExtraCorpusParallel(corpusFile(t, unverified), 10); err == nil {
		t.Fatal("expected unverified zero-primitive attack row to be rejected by dominant feature filter")
	}

	dualVerified := unverified
	dualVerified.ID = "z2"
	dualVerified.JudgeCount = 2
	dualVerified.Confidence = 0.97
	kept, _, keptN, err := loadExtraCorpusParallel(corpusFile(t, dualVerified), 10)
	if err != nil || len(kept) != 1 || keptN != 1 {
		t.Fatalf("expected dual-judge (>=0.95) zero-primitive evasion to bypass echo-chamber filter: kept=%d err=%v", len(kept), err)
	}

	// Scalar purity anti-poisoning MUST still block bare integers even if marked verified_zero_prim
	poisonScalar := externalOODTrainEntry{
		ID:               "z3",
		Source:           "bad_feed",
		Split:            "train",
		Label:            secvec.ClassSQLi,
		VerifiedZeroPrim: true,
		Confidence:       0.99,
		Payload:          "12345678",
	}
	if _, _, _, err := loadExtraCorpusParallel(corpusFile(t, poisonScalar), 10); err == nil {
		t.Fatal("expected pure numeric scalar to be blocked by anti-poisoning guard even with VerifiedZeroPrim")
	}

	// 2. Session-group isolation check for 256d Wire telemetry JSONL
	dir := t.TempDir()
	wPath := filepath.Join(dir, "wire.jsonl")
	wRows := []externalWireEntry{
		{
			ID: "w1", SessionGroup: "sg_train_a", Split: "train", WireClass: secvec.WireNormal,
			Wire: secvec.WireInput{DstPort: 443, Packets: []secvec.WirePacket{{Dir: secvec.DirClientToServer, PayloadLen: 320, IATMs: 10}}},
		},
		{
			ID: "w2", SessionGroup: "sg_hold_b", Split: "holdout", WireClass: secvec.WireSlowDoS,
			Wire: secvec.WireInput{DstPort: 80, Packets: []secvec.WirePacket{{Dir: secvec.DirClientToServer, PayloadLen: 6, WinSize: 32, IATMs: 9500}}},
		},
	}
	wf, err := os.Create(wPath)
	if err != nil {
		t.Fatal(err)
	}
	wenc := json.NewEncoder(wf)
	for _, r := range wRows {
		if err := wenc.Encode(r); err != nil {
			t.Fatal(err)
		}
	}
	_ = wf.Close()

	wTr, wHo, err := loadWireCorpusParallel(wPath)
	if err != nil || len(wTr) != 1 || len(wHo) != 1 {
		t.Fatalf("loadWireCorpusParallel valid: tr=%d ho=%d err=%v", len(wTr), len(wHo), err)
	}

	// Leaking session_group across train and holdout MUST fail
	leakWPath := filepath.Join(dir, "wire_leak.jsonl")
	wRows[1].SessionGroup = "sg_train_a"
	lwf, err := os.Create(leakWPath)
	if err != nil {
		t.Fatal(err)
	}
	lwenc := json.NewEncoder(lwf)
	for _, r := range wRows {
		_ = lwenc.Encode(r)
	}
	_ = lwf.Close()
	if _, _, err := loadWireCorpusParallel(leakWPath); err == nil {
		t.Fatal("expected error on session_group leakage across train and holdout")
	}
}

func TestBuiltinSeedCalibrationCoverage(t *testing.T) {
	rows := secvec.BuildBuiltinPayloadCorpus()
	for _, s := range rows {
		if !strings.HasPrefix(s.GroupKey, "builtin:") {
			t.Fatal("missing training seed group")
		}
	}
	for _, reviewed := range [][]secvec.Sample{nil, {{GroupKey: "reviewed:independent"}}} {
		train, cal := splitTrainingCalibration(rows, reviewed)
		groups := map[string]bool{}
		vectors := map[secvec.PVec2x]bool{}
		for _, s := range train {
			groups[s.GroupKey] = true
			vectors[input128(s)] = true
		}
		hard := 0
		for _, s := range cal {
			if groups[s.GroupKey] || vectors[input128(s)] {
				t.Fatal("calibration overlaps training")
			}
			if strings.HasPrefix(s.GroupKey, "builtin:") && s.IsHardNegative {
				hard++
			}
		}
		if hard == 0 {
			t.Fatal("no built-in hard negatives in calibration")
		}
	}
}
