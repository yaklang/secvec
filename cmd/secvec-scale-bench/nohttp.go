//go:build !minirehs_regions

package main

import (
	"errors"
	"flag"

	sv "github.com/yaklang/secvec"
)

type framingOptions struct{ WireMessage bool }

func bindFraming(*flag.FlagSet, *framingOptions) {}

func configureHTTP(settings, map[string]string, *sv.PayloadSemanticRankModel) (setup, error) {
	return setup{}, errors.New("build with -tags minirehs_regions for HTTP workloads")
}
