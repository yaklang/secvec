//go:build minirehs_regions

// Command 07_http inspects one complete HTTP/1.1 wire message.
package main

import (
	"fmt"
	"log"

	sv "github.com/yaklang/secvec"
)

func main() {
	d, err := sv.DefaultHTTPDetector()
	if err != nil {
		log.Fatal(err)
	}
	cfg, err := sv.DefaultHTTPScreenConfig()
	if err != nil {
		log.Fatal(err)
	}

	var w sv.HTTPRegionWorkspace
	w.SetFramingOptions(sv.HTTPFramingOptions{WireMessage: true})
	raw := []byte("GET /search?q=blue+notebook HTTP/1.1\r\nHost: shop.invalid\r\n\r\n")
	r, err := d.DetectResultInto(raw, cfg, nil, &w, sv.HTTPInputComplete)
	closeErr := w.Close() // DetectionResult owns its data.
	if err != nil {
		log.Fatal(err)
	}
	if closeErr != nil {
		log.Fatal(closeErr)
	}
	fmt.Printf("alert=%t review=%t complete=%t issues=%d risk=%s/%.5f\n",
		r.Alert, r.Review, r.Coverage.Complete, r.Coverage.Issues, r.RiskSource, r.RiskScore)
}
