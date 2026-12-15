// Command 11_policy compares native and caller-defined advice offline.
// The thresholds below only illustrate the API. They have no calibration.
package main

import (
	"fmt"
	"log"

	sv "github.com/yaklang/secvec"
)

func main() {
	m, err := sv.DefaultPayloadModel()
	if err != nil {
		log.Fatal(err)
	}
	r, err := m.DetectPayloadResult([]byte("new notebook"), sv.PayloadResultOptions{})
	if err != nil {
		log.Fatal(err)
	}

	trial := sv.DetectionPolicy{Source: sv.PayloadEvidenceRisk, ReviewAt: .55, AlertAt: .8, BlockAt: .98}
	for _, p := range []sv.DetectionPolicy{{}, trial} {
		advice, err := r.Recommend(p)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("source=%q alert=%t review=%t block_advice=%t\n",
			p.Source, advice.Alert, advice.Review, advice.Block)
	}
	// These helpers discard errors. Use them only after checking the policy
	// against this result. No network operation is performed.
	fmt.Println(r.ShouldAlert(trial), r.ShouldReview(trial), r.ShouldBlock(trial))
}
