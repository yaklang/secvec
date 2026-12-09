package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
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
