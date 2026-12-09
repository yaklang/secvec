package secvec

// The benchmark corpora are data-driven: all payload, HTTP flow, and transport/wire seeds live
// in the embedded JSONL files under datasets/ (payload/, flow/, wire/). Code here only wires the
// default embedded dataset into the historical public builders, keeping 100% API compatibility.
//
// To extend or replace training data, edit/add *.jsonl files under datasets/ (or point
// cmd/secvec-gen at external data with -data-dir / -payload-data / -flow-data / -wire-data)
// without touching Go source.

// BuildBuiltinPayloadCorpus returns the training split of the v2 polymorphic payload corpus
// (retaining the v1 function signature for compatibility).
func BuildBuiltinPayloadCorpus() []Sample {
	train, _ := BuildPayloadBenchmarkDataset()
	return train
}

// BuildBuiltinFlowCorpora returns the training splits for Request, Response, and Traffic models.
func BuildBuiltinFlowCorpora() (reqSamples, respSamples, tfcSamples []Sample) {
	reqT, _, respT, _, tfcT, _ := BuildFlowBenchmarkDataset()
	return reqT, respT, tfcT
}

// BuildPayloadBenchmarkDataset constructs the template-isolated Train / Holdout payload benchmark
// from the embedded datasets/payload/*.jsonl corpus (16 attack classes + 11 benign anchors with
// extensive hard negatives). Every seed template (and all of its polymorphic variants + HTTP
// parameter views) goes EXCLUSIVELY into either Train or Holdout, so there is zero template
// leakage across the split.
func BuildPayloadBenchmarkDataset() (trainSet, holdoutSet []Sample) {
	tr, ho, err := LoadPayloadDatasetFS(embeddedDatasets, "datasets/payload", defaultDatasetOptions())
	if err != nil {
		panic("secvec: failed to load embedded payload dataset: " + err.Error())
	}
	return tr, ho
}

// BuildFlowBenchmarkDataset constructs template-isolated 128d PVec2x Train and Holdout splits
// for RequestClass, ResponseClass, and TrafficClass from the embedded datasets/flow/*.jsonl.
func BuildFlowBenchmarkDataset() (reqTrain, reqHold, respTrain, respHold, tfcTrain, tfcHold []Sample) {
	rqT, rqH, rsT, rsH, tfT, tfH, err := LoadFlowDatasetFS(embeddedDatasets, "datasets/flow", defaultDatasetOptions())
	if err != nil {
		panic("secvec: failed to load embedded flow dataset: " + err.Error())
	}
	return rqT, rqH, rsT, rsH, tfT, tfH
}

// BuildWireBenchmarkDataset constructs 256d PVec4x Train and Holdout splits across all 9
// WireClasses from the embedded datasets/wire/*.jsonl transport scenarios.
func BuildWireBenchmarkDataset() (wireTrain, wireHold []Sample) {
	wT, wH, err := LoadWireDatasetFS(embeddedDatasets, "datasets/wire", defaultDatasetOptions())
	if err != nil {
		panic("secvec: failed to load embedded wire dataset: " + err.Error())
	}
	return wT, wH
}
