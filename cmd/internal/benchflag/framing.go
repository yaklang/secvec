//go:build minirehs_regions

// Package benchflag keeps scanner settings identical between offline tools.
package benchflag

import (
	"flag"

	"github.com/yaklang/secvec"
)

// BindFraming only enables explicitly declared contracts. Recovery of an
// accepted representation does not suppress its protocol anomaly signal.
func BindFraming(f *flag.FlagSet, o *secvec.HTTPFramingOptions) {
	f.BoolVar(&o.WireMessage, "wire-framing", false, "expect one HTTP/1 wire message including body length or transfer framing")
	f.BoolVar(&o.UnfoldHeaders, "unfold-headers", false, "upstream accepts folded ordinary headers as whitespace")
	f.BoolVar(&o.JSONContainers, "json-containers", false, "upstream consumes consecutive JSON objects or arrays")
	f.BoolVar(&o.Base64JSON, "base64-json", false, "upstream accepts a canonical Base64 envelope around a JSON container")
	f.BoolVar(&o.JSONSingleQuotes, "json-single-quotes", false, "upstream accepts unescaped single-quoted strings in JSON containers")
	f.BoolVar(&o.JSONBareKeys, "json-bare-keys", false, "upstream accepts bare ASCII identifier keys in JSON containers")
}
