package secvec

import (
	"math"

	"github.com/yaklang/secvec/plans"
)

// A response owns its own header history. When several challenges and
// redirects are present, retain their original last-observed semantics.
type responseAuth uint8

const (
	responseChallenge responseAuth = iota + 1
	responseRedirect
)

type httpResponseEvidence struct {
	status, length int
	auth           responseAuth
	export         bool
	body           httpResponseBodyFacts
}

type httpResponseBodyFacts struct {
	lines, commaLines, colonLines int
	hits                          [4]int
	present, html, json, dump     bool
}

func (f *httpResponseBodyFacts) project(hb *[40]float32) {
	if !f.present {
		return
	}
	if f.html {
		hb[Dim2xHTTPRespIsHTML-88] = 1
	}
	if f.json {
		hb[Dim2xHTTPRespIsJSON-88] = 1
	}
	// Bulk record dump / CSV / SQL dump signature
	dumpScore := float64(hb[Dim2xHTTPRespAmpDump-88])
	if f.dump {
		dumpScore = math.Max(dumpScore, 0.92)
	}

	if f.lines >= 4 && f.commaLines >= 3 {
		dumpScore = math.Max(dumpScore, 0.88)
	}
	hb[Dim2xHTTPRespAmpDump-88] = clamp01(dumpScore)

	stackHits, secHits, dirHits, echoHits := f.hits[0], f.hits[1], f.hits[2], f.hits[3]
	if stackHits > 0 {
		hb[Dim2xHTTPLeakStackSQL-88] = clamp01(0.60 + 0.35*float64(stackHits))
	}
	if secHits > 0 {
		hb[Dim2xHTTPLeakSecret-88] = clamp01(0.60 + 0.35*float64(secHits))
	}
	if dirHits > 0 {
		hb[Dim2xHTTPLeakDirList-88] = clamp01(0.65 + 0.35*float64(dirHits))
	}
	colonLineBonus := 0.0
	if f.lines >= 4 && f.colonLines >= 3 {
		colonLineBonus = 0.45
	}
	hb[Dim2xHTTPEchoCmd-88] = clamp01(float64(echoHits)*0.55 + colonLineBonus)
}

func (f *httpResponseEvidence) project(httpBlock *[40]float32, pooled88 *[88]float32, request *httpRequestEvidence, requestBytes int, meta FlowMeta) {
	httpBlock[Dim2xHasRespCtx-88] = 1
	status, effRespLen := f.status, f.length
	switch {
	case status >= 200 && status < 300:
		httpBlock[Dim2xHTTPStatus2xx3xx-88] = 1.0
	case status >= 300 && status < 400:
		httpBlock[Dim2xHTTPStatus2xx3xx-88] = 0.5
	case status == 401 || status == 403:
		httpBlock[Dim2xHTTPStatus401403-88] = 1.0
	case status == 404:
		httpBlock[Dim2xHTTPStatus404-88] = 1.0
	case status >= 400 && status < 500:
		httpBlock[Dim2xHTTPStatus404-88] = 0.80
	case status >= 500 && status < 600:
		httpBlock[Dim2xHTTPStatus5xx-88] = 1.0
	}

	switch f.auth {
	case responseChallenge:
		httpBlock[Dim2xHTTPStatus401403-88] = max(httpBlock[Dim2xHTTPStatus401403-88], .85)
	case responseRedirect:
		httpBlock[Dim2xHTTPStatus401403-88] = max(httpBlock[Dim2xHTTPStatus401403-88], .75)
	}
	exportHdr := 0.0
	if f.export {
		exportHdr = .92
	}
	respLog := math.Log1p(float64(effRespLen)) / math.Log1p(131072.0)
	amp := 0.0
	if requestBytes > 0 && effRespLen > 256 {
		diff := math.Log1p(float64(effRespLen)) - math.Log1p(float64(requestBytes))
		if diff > 0 {
			amp = diff / 5.5
		}
	}
	lat := 0.0
	if meta.LatencyMs > 120 {
		lat = math.Log1p(meta.LatencyMs) / math.Log1p(10000.0)
	}
	httpBlock[Dim2xHTTPRespAmpDump-88] = clamp01(math.Max(math.Max(respLog*0.75, amp*0.85), math.Max(lat*0.55, exportHdr)))

	f.body.project(httpBlock)
	// Joint Request-Response Attack Coupling [Dim2xHTTPCoupling = 117]
	reqAtk := math.Max(float64(httpBlock[Dim2xHTTPMaxParamAtk-88]), float64(httpBlock[Dim2xHTTPDebugProbe-88]))
	respBad := math.Max(
		math.Max(float64(httpBlock[Dim2xHTTPEchoCmd-88]), float64(httpBlock[Dim2xHTTPLeakStackSQL-88])),
		math.Max(float64(httpBlock[Dim2xHTTPLeakSecret-88]), float64(httpBlock[Dim2xHTTPLeakDirList-88])),
	)
	if httpBlock[Dim2xHTTPStatus2xx3xx-88] >= 0.9 && (exportHdr > 0.5 || httpBlock[Dim2xHTTPRespAmpDump-88] > 0.72) {
		if reqAtk > 0.40 || httpBlock[Dim2xHTTPIsBulkExport-88] > 0.5 || httpBlock[Dim2xHTTPIsAdmin-88] > 0.5 {
			reqAtk = math.Max(reqAtk, 0.75)
			respBad = math.Max(respBad, 0.80)
		}
	}
	httpBlock[Dim2xHTTPCoupling-88] = clamp01(math.Sqrt(reqAtk * respBad))

	// Encrypted WebShell (Behinder/Godzilla/AntSword) non-browser POST -> 200 compact high-entropy interaction [119]
	if request.method == plans.MethodPost && request.dynamicPath && httpBlock[Dim2xHTTPBrowserUA-88] < 0.6 &&
		httpBlock[Dim2xHTTPStatus2xx3xx-88] >= 0.9 && httpBlock[Dim2xHTTPRespIsHTML-88] == 0 {
		if pooled88[DimB64JWTLike] >= 0.70 || pooled88[DimShannonEntropy] >= 0.68 || pooled88[DimPrimWebShellCode] >= 0.5 {
			httpBlock[Dim2xHTTPWebShellInteract-88] = 0.92
		}
	}
}
