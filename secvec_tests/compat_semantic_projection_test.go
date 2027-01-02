//go:build secvec_accuracy_wip

package secvec_tests

import (
	"reflect"
	"testing"

	"github.com/yaklang/secvec"
)

func TestSemanticResultDetached(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := semanticFixture()
	ranker, err := secvec.DecodePayloadSemanticRankModel(rankSeal(body))
	if err != nil {
		t.Fatal(err)
	}
	var worker secvec.PayloadWorker
	defer worker.Close()
	input := []byte("red+blue%20sky")
	first, _, err := worker.DetectSemanticResult(m, input, ranker)
	if err != nil || first.Syntax == nil || first.Confidence == nil {
		t.Fatal("missing observations", err)
	}
	syntax, confidence := *first.Syntax, *first.Confidence
	var next secvec.DetectionResult
	n := testing.AllocsPerRun(50, func() {
		next, _, err = worker.DetectSemanticResult(m, input, ranker)
	})
	if err != nil || n > 1 || !reflect.DeepEqual(first, next) {
		t.Fatalf("allocations %g, err %v, equal %t", n, err, reflect.DeepEqual(first, next))
	}
	*next.Syntax, *next.Confidence = secvec.DetectionSyntax{}, secvec.ClassConfidence{}
	if *first.Syntax != syntax || *first.Confidence != confidence {
		t.Fatal("observations alias a later result")
	}
}
