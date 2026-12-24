// Copyright (c) 2026 yaklang.io
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Yaklang-Commercial

package secvec

import "math"

func embedPayload2xUsing(raw []byte, session *FieldSession) PVec2x {
	if len(raw) == 0 {
		return PVec2x{}
	}
	if session == nil {
		return EmbedPayload2x(raw)
	}
	var vec PVec2x
	var got bool
	emit := func(r FieldResult) {
		if v, ok := r.Vector(); ok {
			vec = v
			got = true
		} else if r.State == FieldPartial {
			vec = PVec2x(r.Projection.Vector)
			got = true
		}
	}
	if err := session.resetPayloadDetect(0, len(raw), nil, emit); err == nil {
		if used, err := session.Feed(raw, true); err == nil && used == len(raw) && got {
			return vec
		}
	}
	return EmbedPayload2x(raw)
}

func svecWorkerEmbedPayload(raw []byte, session *FieldSession) PVec2x {
	return embedPayload2xUsing(raw, session)
}

func svecPayloadPeak(v *PVec2x, d int) float32 {
	if d < 0 || d >= len(v) {
		return 0
	}
	return svecClamp01f(v[d])
}

// svecProjectPayloadCues projects the S4 sub-threshold cues and genre
// suppressors from a payload vector using the shared projection helpers.
func svecProjectPayloadCues(v *SVec, p2 *PVec2x) {
	if v == nil || p2 == nil {
		return
	}
	peak := func(d int) float32 { return svecPayloadPeak(p2, d) }
	svecProjectS4CuesFrom2x(v, peak)
	svecProjectS4GenresFrom2x(v, peak)
}

// EmbedPayloadSVec projects a standalone payload into SVec and its
// StateObservation without running a classifier. HTTP-only S1/S2 white-box
// and sketch coordinates stay zero; TLS metadata may populate TLS coherence.
func EmbedPayloadSVec(raw []byte, meta ObserveMeta) (SVec, StateObservation) {
	var p2 PVec2x
	if len(raw) > 0 {
		p2 = EmbedPayload2x(raw)
	}
	return svecBuildPayload(raw, &p2, DetectionResult{}, false, meta)
}

func svecBuildPayload(raw []byte, p2 *PVec2x, res DetectionResult, hasResult bool, meta ObserveMeta) (SVec, StateObservation) {
	var v SVec
	var enc StateEncodingMask
	var flags StateFlags
	if meta.TLS != nil && meta.TLS.Present {
		v[DimSVecTLSStackCoherence] = svecTLSStackCoherence(meta.TLS, false, 0, false)
	}

	// S3: focus morphology of the whole payload. Location role stays 0 (whole-flow).
	if len(raw) == 0 {
		v[DimSVecFocusScalarPurity] = 1.0
	} else {
		if p2 == nil {
			fallback := EmbedPayload2x(raw)
			p2 = &fallback
		}
		var layers int
		enc, layers = svecEncodingScanContainer(raw, svecLooksLikeJSONContainer(raw))
		svecProjectFocusFromPVec2x(&v, p2, raw, enc, layers, false)
	}

	// S4: sub-threshold cues and suppressors from the payload projection.
	if p2 != nil {
		svecProjectPayloadCues(&v, p2)
	}

	if hasResult {
		if res.Alert || res.Review {
			v[DimSVecCtxResolvedConf] = 0
		} else if res.Coverage.Complete {
			if res.Attribution == string(PayloadFromContext) {
				v[DimSVecCtxResolvedConf] = 1
			} else {
				v[DimSVecCtxResolvedConf] = .5
			}
		}
		v[DimSVecPrimaryRisk] = svecClamp01(res.RiskScore)
	} else if len(raw) > 0 {
		v[DimSVecCtxResolvedConf] = .5
		maxCue := max(v[DimSVecCueSQLi], max(v[DimSVecCueXSS], max(v[DimSVecCueCMDi], max(v[DimSVecCuePathLFI], max(v[DimSVecCueSSRFRedir], max(v[DimSVecCueSSTIJNDI], max(v[DimSVecCueDeserXXE], v[DimSVecCueNoSQLPromptAuth])))))))
		v[DimSVecPrimaryRisk] = svecClamp01f(maxCue)
	}
	v[DimSVecRespErrorAuth] = svecResponseErrorAuth(meta.StatusCode)
	leak := svecClamp01f(meta.RespLeakScore)
	lat := 0.0
	if meta.LatencyMs > 0 && !math.IsNaN(meta.LatencyMs) {
		lat = meta.LatencyMs / 4000.0
	}
	v[DimSVecRespLeakAmpRTT] = max(leak, svecClamp01(lat))

	var sessionHash uint64
	if len(meta.SessionKey) > 0 {
		sessionHash = svecKeyedHash64(meta.TenantSalt, svecDomainSession, meta.SessionKey)
		flags |= StateFlagHasSession
		v[DimSVecAuthPresence] = 1.0
		v[DimSVecSessionEntropy] = svecTokenQuality(meta.SessionKey)
	}
	var routeKey uint64
	if len(meta.RouteKey) > 0 {
		h := svecSketchSeed ^ svecDomainRoute ^ uint64(len(meta.RouteKey))*0x9e3779b97f4a7c15
		h = svecHashStringUpdate(h, meta.RouteKey)
		routeKey = svecMix64(h)
		endpointSketch := v[DimSVecEndpointSchemaSketch0 : DimSVecEndpointSchemaSketch0+DimSVecEndpointSchemaSketchCnt]
		svecProjectStringToken(endpointSketch, svecDomainEndpoint, meta.RouteKey, 1.0)
		segStart := -1
		for i := 0; i <= len(meta.RouteKey); i++ {
			if i < len(meta.RouteKey) && meta.RouteKey[i] != '/' && meta.RouteKey[i] != '.' {
				if segStart < 0 {
					segStart = i
				}
				continue
			}
			if segStart >= 0 {
				svecProjectLowerStringToken(endpointSketch, svecDomainEndpoint, meta.RouteKey[segStart:i], 1.1)
				segStart = -1
			}
		}
		v[DimSVecResourceGranularity] = 0.85
	}

	NormalizeSVecInto(&v, &v)
	q := v.QuantizeSQ8()

	if hasResult {
		if res.Alert {
			flags |= StateFlagAlert
		}
		if res.Review {
			flags |= StateFlagReview
		}
		if !res.Coverage.Complete {
			flags |= StateFlagIncomplete
		}
		if res.ProtocolAnomaly {
			flags |= StateFlagProtocolAnomaly
		}
		if res.SerializedContent != 0 {
			flags |= StateFlagSerializedContent
		}
		if !res.Alert && res.Coverage.Complete && !res.ProtocolAnomaly && res.Coverage.Issues == 0 {
			flags |= StateFlagMayResolveBenign
		}
	} else if len(raw) > 0 {
		flags |= StateFlagMayResolveBenign
	}
	if meta.StatusCode != 0 || meta.RespLeakScore > 0 {
		flags |= StateFlagHasResponse
	}
	var fieldVal uint64
	if len(raw) > 0 {
		fieldVal = uint64(svecPublicFieldID(LocBody, "_payload"))<<stateEnvFieldIDShift | uint64(svecKeyedHash32(meta.TenantSalt, svecDomainFocusVal, raw))
	}
	env := StateEnvelope{
		RecordID:      meta.RecordID,
		TimestampNs:   meta.TimestampNs,
		SessionHash:   sessionHash,
		SourceNetKey:  svecSourceNetKey(meta.TenantSalt, meta.ClientAddr),
		ExactRouteKey: routeKey,
		FieldAndValID: fieldVal,
		PrimaryIntID:  0,
		FlagsMeta:     svecPackFlagsMeta(flags, enc, meta.StatusCode, meta.LatencyMs),
	}
	return v, StateObservation{Vec: q, Envelope: env}
}

// ObservePayloadResult returns DetectPayloadResult's exact decision together
// with its first-pass StateObservation.
func (m *Model) ObservePayloadResult(raw []byte, options PayloadResultOptions, meta ObserveMeta) (DetectionResult, StateObservation, error) {
	var p2 PVec2x
	res, err := m.detectPayloadResultWithVecUsing(raw, options, nil, &p2)
	_, obs := svecBuildPayload(raw, &p2, res, true, meta)
	return res, obs, err
}

// ObserveResult is the worker-backed form of ObservePayloadResult with the
// usual busy/closed lifecycle and reusable scan scratch.
func (w *PayloadWorker) ObserveResult(m *Model, raw []byte, options PayloadResultOptions, meta ObserveMeta) (DetectionResult, StateObservation, error) {
	if err := w.enter(); err != nil {
		var r DetectionResult
		r.Coverage.InputBytes = len(raw)
		r.Review = true
		r.summarize()
		var p2 PVec2x
		_, obs := svecBuildPayload(raw, &p2, r, true, meta)
		return r, obs, err
	}
	defer w.state.Store(payloadReady)
	var p2 PVec2x
	res, err := m.detectPayloadResultWithVecUsing(raw, options, &w.session, &p2)
	_, obs := svecBuildPayload(raw, &p2, res, true, meta)
	return res, obs, err
}

// Observe runs DetectPayload with this worker's workspace and returns the
// same PayloadDetection together with its first-pass StateObservation.
func (w *PayloadWorker) Observe(m *Model, raw []byte, meta ObserveMeta) (PayloadDetection, StateObservation, error) {
	if err := w.enter(); err != nil {
		return PayloadDetection{Incomplete: true, Review: true}, StateObservation{}, err
	}
	defer w.state.Store(payloadReady)
	var p2 PVec2x
	r, err := m.detectPayloadWithVecUsing(raw, ContentOff, nil, nil, nil, &w.session, &p2)
	dr := DetectionResult{
		RiskScore:         float64(r.Risk),
		RiskSource:        PayloadEvidenceRisk,
		Family:            r.Family,
		Attribution:       string(r.Source),
		Alert:             r.Alert,
		Review:            r.Review || err != nil,
		SerializedContent: r.SerializedContent,
		Coverage: DetectionCoverage{
			Complete:     err == nil && !r.Incomplete && len(raw) > 0 && r.ScannedBytes == len(raw),
			InputBytes:   len(raw),
			PayloadBytes: r.ScannedBytes,
			Segments:     r.Segments,
		},
	}
	_, obs := svecBuildPayload(raw, &p2, dr, true, meta)
	return r, obs, err
}
