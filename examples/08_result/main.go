// Command 08_result reads a detached observation. Never log request bytes.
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
	r, err := m.DetectPayloadResult([]byte("SELECT title FROM books"), sv.PayloadResultOptions{})
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("risk=%s/%.5f family=%q complete=%t uncertainty=%#x\n",
		r.RiskSource, r.RiskScore, r.Family, r.Coverage.Complete, r.Uncertainty)
	if c := r.Confidence; c != nil {
		fmt.Printf("segment class=%q confidence=%.5f\n", c.Label, c.Score)
	}
	if p := r.AttackProbability; p != nil {
		fmt.Printf("calibrated probability=%.5f\n", *p)
	}
	if e := r.Evidence; e.End > e.Start {
		fmt.Printf("source bytes=[%d,%d) localized=%t decoded=%t\n", e.Start, e.End, e.Localized, e.Decoded)
	}
	advice, err := r.Recommend(sv.DetectionPolicy{})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("native alert=%t review=%t advice=%+v\n", r.Alert, r.Review, advice)
}
