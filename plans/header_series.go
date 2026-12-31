package plans

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// Property roles are committed by the property dictionary before their
// value productions begin. A request target and a route reference use a
// common identity space. The compiler has no protocol-specific word IDs.
const (
	SeriesTarget uint16 = iota + 1
	SeriesHost
	SeriesForwardedHost
	SeriesRoute
	SeriesOverride
	SeriesHops
	SeriesOrigin
	SeriesPeer
	SeriesForwarded
	SeriesLength
	SeriesTransfer
	SeriesKey
	SeriesOriginURI
	SeriesReferrer
	SeriesAttribute
	SeriesAgent
	SeriesConflictingEntity
)
const (
	TransferChunked uint16 = iota + 1
	TransferOther
)

func seriesWords(s ...string) *ragel.ExactWords {
	w, e := ragel.CompileExactWords(s)
	if e != nil {
		panic(e)
	}
	return w
}
func series(r ...ragel.SeriesRule) *ragel.SeriesPlan {
	p, e := ragel.CompileSeries(r...)
	if e != nil {
		panic(e)
	}
	return p
}

// Keep decimal syntax and interpreted magnitude separate. A leading
// sign is observable even when the numeric consumer rejects its value.
// A nonstandard coding must resemble the framing token itself.
func framingSpelling(expr string) *ragel.SpellingPlan {
	a, err := ragel.CompileASCIIClassifier([]string{expr}, 64)
	if err != nil {
		panic(err)
	}
	p, err := ragel.CompileSpelling("", nil)
	if err != nil {
		panic(err)
	}
	p, err = p.WithAdditionalForms(a)
	if err != nil {
		panic(err)
	}
	return p
}

var signedExtent = framingSpelling("[ \t]*[+-][0-9]+[ \t]*")
var embeddedCoding = framingSpelling("(?i:[^,\\r\\n]*chunked[^,\\r\\n]*)")

var targetSeries = series(ragel.SeriesRule{ID: SeriesTarget, Kind: ragel.SeriesReference, Path: RequestPath(), Label: ragel.CompileSeriesLabel("P:", false, false)})
var headerSeries = func() *ragel.SeriesPlan {
	const ws = " \t"
	token := seriesWords("unknown")
	coding, e := ragel.CompileExactIDs([]string{"chunked", "gzip", "deflate", "compress", "identity", "br"}, []uint16{TransferChunked, TransferOther, TransferOther, TransferOther, TransferOther, TransferOther})
	if e != nil {
		panic(e)
	}
	trust := func(id uint16, k TrustHeaderKind, kind ragel.SeriesKind) ragel.SeriesRule {
		r := ragel.SeriesRule{ID: id, Property: HeaderTrust, Mask: HeaderTrustKindMask, Value: ragel.Class(k), Kind: kind, Trim: ws}
		if kind == ragel.SeriesEndpoints {
			r.Words = token
			r.Percent, r.WideDigits = true, true
			if k == TrustHeaderIPChain || k == TrustHeaderForwarded7239 {
				r.Placeholder, r.Separators = true, ","
			}
			if k == TrustHeaderForwarded7239 {
				r.Separators, r.Quote, r.Assign, r.Key = ",;", '"', '=', "for"
			}
		}
		return r
	}
	return series(
		ragel.SeriesRule{ID: SeriesAgent, Property: HeaderUserAgent, Kind: ragel.SeriesTerms, Terms: vecplan.AgentMarkers()},
		ragel.SeriesRule{ID: SeriesOriginURI, Property: HeaderOrigin, Kind: ragel.SeriesLocator, Locator: vecplan.DestinationSyntax()},
		ragel.SeriesRule{ID: SeriesReferrer, Property: HeaderReferer, Kind: ragel.SeriesLocator, Locator: vecplan.DestinationSyntax()},
		ragel.SeriesRule{ID: SeriesHost, Property: HeaderHost, Kind: ragel.SeriesAuthority, Trim: ws},
		ragel.SeriesRule{ID: SeriesRoute, Property: HeaderRoute, Kind: ragel.SeriesReference, Trim: ws},
		ragel.SeriesRule{ID: SeriesLength, Property: HeaderContentLength, Kind: ragel.SeriesNumbers, Spelling: signedExtent, Trim: ws, Separators: ","},
		ragel.SeriesRule{ID: SeriesTransfer, Property: HeaderTransferEncoding, Kind: ragel.SeriesWords, Spelling: embeddedCoding, Words: coding, Trim: ws, Separators: ","},
		trust(SeriesForwardedHost, TrustHeaderForwardedHost, ragel.SeriesAuthority),
		trust(SeriesOverride, TrustHeaderRouteOverride, ragel.SeriesReference),
		trust(SeriesOrigin, TrustHeaderSingleIP, ragel.SeriesEndpoints),
		trust(SeriesPeer, TrustHeaderBypassIP, ragel.SeriesEndpoints),
		trust(SeriesHops, TrustHeaderIPChain, ragel.SeriesEndpoints),
		trust(SeriesForwarded, TrustHeaderForwarded7239, ragel.SeriesEndpoints),
	)
}()
