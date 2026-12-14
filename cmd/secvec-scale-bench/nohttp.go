//go:build !minirehs_regions

package main

import (
	"errors"

	sv "github.com/yaklang/secvec"
)

func configureHTTP(settings, map[string]string, *sv.PayloadSemanticRankModel) (setup, error) {
	return setup{}, errors.New("build with -tags minirehs_regions for HTTP workloads")
}
