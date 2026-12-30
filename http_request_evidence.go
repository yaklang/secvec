package secvec

import "github.com/yaklang/secvec/plans"

// The request shape retains only committed labels, counts and flags.
// No field slices, scratch handles or deferred string comparisons survive.
type httpRequestEvidence struct {
	method                                             plans.MethodClass
	depth, dynamic, headers                            int
	dynamicPath, language, fetch, rpcMedia, signature  bool
	authorization, cookie, bodyRPC, bodyUpload, upload bool
	anomaly                                            float32
	path                                               struct{ staticExt, authLogin, bulkExport, upload, webhookRPC, admin, debugProbe, debugMetrics bool }
	agent                                              struct{ present, scannerTool, aiOrCLIAgent, sdkClient, mozilla5, browserEngine bool }
}

func (r *httpRequestEvidence) capturePath(sc *httpProtocolFlags, h *httpRules) {
	if sc == nil {
		return
	}
	r.path.staticExt = sc.HasFlag(h.pathFlags.staticExt)
	r.path.authLogin = sc.HasFlag(h.pathFlags.authLogin)
	r.path.bulkExport = sc.HasFlag(h.pathFlags.bulkExport)
	r.path.upload = sc.HasFlag(h.pathFlags.upload)
	r.path.webhookRPC = sc.HasFlag(h.pathFlags.webhookRPC)
	r.path.admin = sc.HasFlag(h.pathFlags.admin)
	r.path.debugProbe = sc.HasFlag(h.pathFlags.debugProbe)
	r.path.debugMetrics = sc.HasFlag(h.pathFlags.debugMetrics)
}

func (r *httpRequestEvidence) captureAgent(sc *httpProtocolFlags, h *httpRules) {
	if sc == nil {
		return
	}
	r.agent.present = true
	r.agent.scannerTool = sc.HasFlag(h.uaFlags.scannerTool)
	r.agent.aiOrCLIAgent = sc.HasFlag(h.uaFlags.aiOrCLIAgent)
	r.agent.sdkClient = sc.HasFlag(h.uaFlags.sdkClient)
	r.agent.mozilla5 = sc.HasFlag(h.uaFlags.mozilla5)
	r.agent.browserEngine = sc.HasFlag(h.uaFlags.browserEngine)
}

func methodRisk(m plans.MethodClass) float32 {
	switch m {
	case plans.MethodRead:
		return 0.15
	case plans.MethodPost:
		return 0.65
	case plans.MethodPut, plans.MethodPatch:
		return 0.80
	case plans.MethodDelete:
		return 0.92
	default:
		return 1.0
	}
}

func (r *httpRequestEvidence) project(hb *[40]float32) {
	hb[Dim2xHasHTTPCtx-88] = 1
	hb[Dim2xHTTPMethodRisk-88] = methodRisk(r.method)
	if r.depth > 0 {
		hb[Dim2xHTTPPathDepth-88] = clamp01(float64(r.depth) / 8.0)
		hb[Dim2xHTTPPathDynRatio-88] = clamp01(float64(r.dynamic) / float64(r.depth))
	}
	if r.signature {
		hb[Dim2xHTTPIsWebhookRPC-88] = 0.9
	}
	if r.rpcMedia || r.bodyRPC {
		hb[Dim2xHTTPIsWebhookRPC-88] = 0.95
	}
	if r.authorization {
		hb[Dim2xHTTPHasAuth-88] = 1
	} else if r.cookie {
		hb[Dim2xHTTPHasAuth-88] = 0.8
	}
	hb[Dim2xHTTPWAFBypassHdr-88] = r.anomaly
	r.projectPath(hb)
	r.projectAgent(hb)
	if r.bodyUpload {
		hb[Dim2xHTTPIsUpload-88] = 1
	} else if r.upload {
		hb[Dim2xHTTPIsUpload-88] = 0.95
	}
}

func (r *httpRequestEvidence) projectPath(hb *[40]float32) {
	if r.path.staticExt {
		hb[Dim2xHTTPIsStaticExt-88] = 1.0
	}
	if r.path.authLogin {
		hb[Dim2xHTTPIsAuthLogin-88] = 0.95
	}
	if r.path.bulkExport {
		hb[Dim2xHTTPIsBulkExport-88] = 0.95
	}
	if (r.method == plans.MethodPost || r.method == plans.MethodPut) && r.path.upload {
		hb[Dim2xHTTPIsUpload-88] = 0.85
	}
	if r.path.webhookRPC {
		hb[Dim2xHTTPIsWebhookRPC-88] = 0.95
	}
	if r.path.admin {
		if hb[Dim2xHTTPIsAuthLogin-88] >= 0.9 || hb[Dim2xHTTPIsBulkExport-88] >= 0.9 {
			hb[Dim2xHTTPIsAdmin-88] = 0.35
		} else {
			hb[Dim2xHTTPIsAdmin-88] = 0.92
		}
	}
	if r.path.debugProbe {
		hb[Dim2xHTTPDebugProbe-88] = 0.95
		if hb[Dim2xHTTPIsAdmin-88] > 0.30 {
			hb[Dim2xHTTPIsAdmin-88] = 0.25
		}
	} else if r.path.debugMetrics {
		hb[Dim2xHTTPDebugProbe-88] = 0.22
	}
}

func (r *httpRequestEvidence) projectAgent(hb *[40]float32) {
	if !r.agent.present {
		hb[Dim2xHTTPScannerUA-88] = 0.70
		return
	}

	switch {
	case r.agent.scannerTool:
		hb[Dim2xHTTPScannerUA-88] = 1.00
	case r.agent.aiOrCLIAgent:
		hb[Dim2xHTTPScannerUA-88] = 0.76
	case r.agent.sdkClient:
		hb[Dim2xHTTPScannerUA-88] = 0.18
	case r.agent.mozilla5 && r.agent.browserEngine:
		score := 0.55
		if r.language {
			score += 0.25
		}
		if r.fetch || r.headers >= 7 {
			score += 0.20
		}
		hb[Dim2xHTTPBrowserUA-88] = clamp01(score)
	}
}
