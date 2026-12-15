//go:build minirehs_regions

// Command 09_shadow records advice without changing traffic.
package main

import (
	"errors"
	"fmt"
	"log"

	sv "github.com/yaklang/secvec"
)

func run() (err error) {
	d, err := sv.DefaultHTTPDetector()
	if err != nil {
		return err
	}
	cfg, err := sv.DefaultHTTPScreenConfig()
	if err != nil {
		return err
	}

	var w sv.HTTPRegionWorkspace
	defer func() { err = errors.Join(err, w.Close()) }()
	w.SetFramingOptions(sv.HTTPFramingOptions{WireMessage: true})
	samples := []struct {
		msg   string
		state sv.HTTPInputState
	}{
		{"GET /catalog HTTP/1.1\r\nHost: shop.invalid\r\nCookie: color=blue\r\n\r\n", sv.HTTPInputComplete},
		{"GET /catalog HTTP/1.1\r\nHost: shop.invalid\r\n\r\n", sv.HTTPInputUnknown},
		{"POST /notes HTTP/1.1\r\nHost: shop.invalid\r\nContent-Length: 12\r\n\r\nabc", sv.HTTPInputPartial},
	}
	for _, sample := range samples {
		// Consume the borrowed detection before the next use of w.
		det, advice, err := d.ShadowInto([]byte(sample.msg), cfg, nil, &w, sv.HTTPShadowOptions{Input: sample.state})
		fmt.Printf("alert=%t review=%t action=%s status=%#x issues=%#x reasons=%#x would_block=%t error=%t\n",
			det.Alert, det.Review, advice.Action, advice.Status, advice.Issues, advice.Reasons, advice.WouldBlock(), err != nil)
		if err != nil {
			return err
		}
	}
	return nil
}
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
