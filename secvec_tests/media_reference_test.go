package secvec_tests

import (
	"strings"

	"github.com/yaklang/secvec/plans"
)

// Independent scalar references, kept out of the production classifier.
func referenceRawRPC(v string) bool {
	return strings.Contains(v, "grpc") || strings.Contains(v, "protobuf") || strings.Contains(v, "connect+proto")
}
func referenceRPCMedia(ct string) plans.RPCFormat {
	if len(ct) < len("application/") || ct[:len("application/")] != "application/" {
		return 0
	}
	media, _, _ := strings.Cut(ct[len("application/"):], ";")
	media = strings.TrimSpace(media)
	switch media {
	case "proto", "protobuf", "x-protobuf", "vnd.google.protobuf":
		return plans.RPCProto
	}
	prefix, suffix, hasSuffix := strings.Cut(media, "+")
	mode := plans.RPCFramed
	switch prefix {
	case "grpc", "grpc-web":
	case "grpc-web-text":
		mode |= plans.RPCText
	case "connect":
		if !hasSuffix {
			return 0
		}
		mode |= plans.RPCConnect
	default:
		return 0
	}
	switch {
	case !hasSuffix || suffix == "proto":
		return mode | plans.RPCProto
	case suffix == "json":
		return mode | plans.RPCJSON
	default:
		return mode | plans.RPCUnknown
	}
}

func referenceJSONMedia(media string) (bool, plans.JSONFormat) {
	media, _, _ = strings.Cut(media, ";")
	media = strings.TrimSpace(media)
	switch media {
	case "application/x-ndjson", "application/ndjson", "application/x-json-stream":
		return true, plans.JSONLines
	case "application/json", "text/json", "application/csp-report":
		return true, plans.JSONSingle
	}
	return strings.HasSuffix(media, "+json"), plans.JSONSingle
}

func referencePlainJSON(media string) bool {
	media, _, _ = strings.Cut(media, ";")
	media = strings.TrimSpace(media)
	return media == "application/json" || media == "text/json"
}
