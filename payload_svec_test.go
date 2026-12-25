// Copyright (c) 2026 yaklang.io
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Yaklang-Commercial

package secvec

import (
	"fmt"
	"math"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

func psvecTestMeta() ObserveMeta {
	var salt [32]byte
	for i := range salt {
		salt[i] = byte(i*13 + 7)
	}
	return ObserveMeta{
		RecordID:    0x515ec7,
		TimestampNs: 1_700_000_000_000_000_000,
		TenantSalt:  salt,
		ClientAddr:  netip.MustParseAddr("203.0.113.44"),
		StatusCode:  200,
		LatencyMs:   37,
	}
}

func psvecProseFixture(repeats int) []byte {
	return []byte(strings.Repeat("The quarterly report summarizes clean operational metrics, routine catalog documentation, and standard service notes across regional teams. ", repeats))
}

func psvecJSONFixture() []byte {
	var b strings.Builder
	b.WriteString("[\n")
	const n = 64
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b,
			`{"id":%d,"name":"catalog-item-%04d","category":"widgets","description":"clean structured record number %d with steady prose fields and tags","tags":["alpha","beta","gamma"],"price":%d}`,
			i, i, i, 100+i)
		if i < n-1 {
			b.WriteString(",\n")
		} else {
			b.WriteString("\n]\n")
		}
	}
	return []byte(b.String())
}

func psvecTextFixture(injectXSS bool) []byte {
	var b strings.Builder
	const n = 60
	for i := 0; i < n; i++ {
		if injectXSS && i == 31 {
			fmt.Fprintf(&b, "Paragraph %02d: <script>alert(document.cookie)</script> probe hidden inside a long benign operational text report.\n", i)
		} else {
			fmt.Fprintf(&b, "Paragraph %02d: The quarterly report summarizes clean operational metrics, normal catalog updates, routine documentation notes, and standard service responses across teams without anomalous syntax.\n", i)
		}
	}
	return []byte(b.String())
}

func TestPayloadObserveSinglePassParity(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	meta := psvecTestMeta()
	multiJSON := psvecJSONFixture()
	multiText := psvecTextFixture(false)
	multiAttack := psvecTextFixture(true)

	type psvecCase struct {
		name    string
		raw     []byte
		minSegs int
		check   func(t *testing.T, raw []byte, d PayloadDetection, r DetectionResult, obs StateObservation)
	}
	cases := []psvecCase{
		{
			name: "empty",
			raw:  nil,
			check: func(t *testing.T, _ []byte, d PayloadDetection, r DetectionResult, obs StateObservation) {
				if !r.Review || !d.Incomplete || d.Segments != 0 || r.Coverage.Complete {
					t.Fatalf("empty decision mismatch: det=%+v res=%+v", d, r)
				}
				v := obs.Vec.Dequantize()
				if v[DimSVecFocusScalarPurity] < .95 || v[DimSVecPrimaryRisk] > .05 {
					t.Fatalf("empty morphology/outcome: purity=%g risk=%g", v[DimSVecFocusScalarPurity], v[DimSVecPrimaryRisk])
				}
			},
		},
		{
			name:    "clean_numeric",
			raw:     []byte("10523843"),
			minSegs: 1,
			check: func(t *testing.T, _ []byte, d PayloadDetection, r DetectionResult, obs StateObservation) {
				v := obs.Vec.Dequantize()
				if d.Alert || d.Review || v[DimSVecFocusScalarPurity] < .80 || v[DimSVecPrimaryRisk] > .05 {
					t.Fatalf("numeric morphology/outcome: purity=%g risk=%g det=%+v", v[DimSVecFocusScalarPurity], v[DimSVecPrimaryRisk], d)
				}
			},
		},
		{
			name:    "clean_uuid",
			raw:     []byte("550e8400-e29b-41d4-a716-446655440000"),
			minSegs: 1,
			check: func(t *testing.T, _ []byte, d PayloadDetection, r DetectionResult, obs StateObservation) {
				v := obs.Vec.Dequantize()
				if d.Alert || d.Review || v[DimSVecFocusScalarPurity] < .80 || v[DimSVecPrimaryRisk] > .05 {
					t.Fatalf("uuid morphology/outcome: purity=%g risk=%g det=%+v", v[DimSVecFocusScalarPurity], v[DimSVecPrimaryRisk], d)
				}
			},
		},
		{
			name:    "clean_ident",
			raw:     []byte("alphaBetaIdentifier42"),
			minSegs: 1,
			check: func(t *testing.T, _ []byte, d PayloadDetection, r DetectionResult, obs StateObservation) {
				v := obs.Vec.Dequantize()
				if d.Alert || d.Review || v[DimSVecFocusScalarPurity] < .60 || v[DimSVecPrimaryRisk] > .05 {
					t.Fatalf("ident morphology/outcome: purity=%g risk=%g det=%+v", v[DimSVecFocusScalarPurity], v[DimSVecPrimaryRisk], d)
				}
			},
		},
		{
			name:    "benign_prose",
			raw:     psvecProseFixture(4),
			minSegs: 1,
			check: func(t *testing.T, _ []byte, d PayloadDetection, r DetectionResult, obs StateObservation) {
				v := obs.Vec.Dequantize()
				if d.Alert || d.Review || v[DimSVecFocusProseNat] < .40 || v[DimSVecGenreProse] < .40 || v[DimSVecPrimaryRisk] > .10 {
					t.Fatalf("prose morphology/genre: prose=%g genre=%g risk=%g det=%+v", v[DimSVecFocusProseNat], v[DimSVecGenreProse], v[DimSVecPrimaryRisk], d)
				}
			},
		},
		{
			name:    "single_sqli",
			raw:     []byte("id' AND 1=1--"),
			minSegs: 1,
			check: func(t *testing.T, _ []byte, d PayloadDetection, r DetectionResult, obs StateObservation) {
				v := obs.Vec.Dequantize()
				if !d.Alert || d.Family != ClassSQLi || v[DimSVecCueSQLi] < .70 || v[DimSVecFocusQuoteImbalance] < .40 || v[DimSVecPrimaryRisk] < .80 {
					t.Fatalf("sqli cues/morphology: cue=%g quote=%g risk=%g det=%+v", v[DimSVecCueSQLi], v[DimSVecFocusQuoteImbalance], v[DimSVecPrimaryRisk], d)
				}
			},
		},
		{
			name:    "single_xss",
			raw:     []byte("<script>alert(document.cookie)</script>"),
			minSegs: 1,
			check: func(t *testing.T, _ []byte, d PayloadDetection, r DetectionResult, obs StateObservation) {
				v := obs.Vec.Dequantize()
				if !d.Alert || d.Family != ClassXSS || v[DimSVecCueXSS] < .70 || v[DimSVecPrimaryRisk] < .80 {
					t.Fatalf("xss cues: cue=%g risk=%g det=%+v", v[DimSVecCueXSS], v[DimSVecPrimaryRisk], d)
				}
			},
		},
		{
			name:    "single_cmdi",
			raw:     []byte("1; cat /etc/passwd"),
			minSegs: 1,
			check: func(t *testing.T, _ []byte, d PayloadDetection, r DetectionResult, obs StateObservation) {
				v := obs.Vec.Dequantize()
				if !d.Alert || d.Family != ClassCMDi || v[DimSVecCueCMDi] < .70 || v[DimSVecPrimaryRisk] < .80 {
					t.Fatalf("cmdi cues: cue=%g risk=%g det=%+v", v[DimSVecCueCMDi], v[DimSVecPrimaryRisk], d)
				}
			},
		},
		{
			name:    "multi_json",
			raw:     multiJSON,
			minSegs: 6,
			check: func(t *testing.T, _ []byte, d PayloadDetection, r DetectionResult, obs StateObservation) {
				v := obs.Vec.Dequantize()
				if d.Alert || d.Review || d.Segments < 6 || v[DimSVecFocusLenLog] < .70 || v[DimSVecFocusBracketDepth] < .50 || v[DimSVecPrimaryRisk] > .10 {
					t.Fatalf("multi json morphology: segs=%d lenlog=%g bracket=%g risk=%g alert=%v", d.Segments, v[DimSVecFocusLenLog], v[DimSVecFocusBracketDepth], v[DimSVecPrimaryRisk], d.Alert)
				}
			},
		},
		{
			name:    "multi_text",
			raw:     multiText,
			minSegs: 6,
			check: func(t *testing.T, _ []byte, d PayloadDetection, r DetectionResult, obs StateObservation) {
				v := obs.Vec.Dequantize()
				if d.Alert || d.Review || d.Segments < 6 || v[DimSVecFocusLenLog] < .70 || v[DimSVecGenreProse] < .40 || v[DimSVecPrimaryRisk] > .10 {
					t.Fatalf("multi text morphology: segs=%d lenlog=%g prose=%g risk=%g alert=%v", d.Segments, v[DimSVecFocusLenLog], v[DimSVecGenreProse], v[DimSVecPrimaryRisk], d.Alert)
				}
			},
		},
		{
			name:    "multi_text_attack_outlier",
			raw:     multiAttack,
			minSegs: 6,
			check: func(t *testing.T, _ []byte, d PayloadDetection, r DetectionResult, obs StateObservation) {
				v := obs.Vec.Dequantize()
				if !d.Alert || d.Family != ClassXSS || d.Segments < 6 || v[DimSVecCueXSS] < .70 || v[DimSVecPrimaryRisk] < .80 {
					t.Fatalf("multi attack cues: segs=%d cue=%g risk=%g det=%+v", d.Segments, v[DimSVecCueXSS], v[DimSVecPrimaryRisk], d)
				}
			},
		},
	}

	var w PayloadWorker
	defer w.Close()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, derr := m.DetectPayload(tc.raw)
			detRes, drerr := m.DetectPayloadResult(tc.raw, PayloadResultOptions{})
			res, obs, rerr := m.ObservePayloadResult(tc.raw, PayloadResultOptions{}, meta)
			wres, wobs, wrerr := w.ObserveResult(m, tc.raw, PayloadResultOptions{}, meta)
			wd, wdobs, wderr := w.Observe(m, tc.raw, meta)
			if (derr != nil) || (drerr != nil) || (rerr != nil) || (wrerr != nil) || (wderr != nil) {
				t.Fatalf("unexpected errors: detect=%v detectResult=%v observe=%v workerResult=%v workerObserve=%v", derr, drerr, rerr, wrerr, wderr)
			}
			if !reflect.DeepEqual(detRes, res) {
				t.Fatalf("DetectPayloadResult != ObservePayloadResult:\nwant=%+v\ngot =%+v", detRes, res)
			}
			if !reflect.DeepEqual(wres, res) || wobs != obs {
				t.Fatalf("PayloadWorker.ObserveResult parity mismatch:\ngot =%+v obs=%+v\nwant=%+v obs=%+v", wres, wobs, res, obs)
			}
			if !reflect.DeepEqual(wd, d) || wdobs != obs {
				t.Fatalf("PayloadWorker.Observe parity mismatch:\ngot =%+v obs=%+v\nwant=%+v obs=%+v", wd, wdobs, d, obs)
			}
			if tc.minSegs > 0 && d.Segments < tc.minSegs {
				t.Fatalf("segments = %d, want >= %d", d.Segments, tc.minSegs)
			}
			if res.Alert != d.Alert || res.Review != d.Review || res.Family != d.Family ||
				res.RiskScore != float64(d.Risk) || res.SerializedContent != d.SerializedContent ||
				res.Coverage.InputBytes != len(tc.raw) || res.Coverage.PayloadBytes != d.ScannedBytes ||
				res.Coverage.Segments != d.Segments {
				t.Fatalf("decision parity mismatch:\ndetect=%+v\nresult=%+v", d, res)
			}
			if res.Coverage.Complete != (len(tc.raw) > 0 && !d.Incomplete) {
				t.Fatalf("coverage complete=%v for len=%d incomplete=%v", res.Coverage.Complete, len(tc.raw), d.Incomplete)
			}
			flags := obs.Envelope.Flags()
			if (flags&StateFlagAlert != 0) != res.Alert ||
				(flags&StateFlagReview != 0) != res.Review ||
				(flags&StateFlagIncomplete != 0) != !res.Coverage.Complete {
				t.Fatalf("state flags %#x disagree with result %+v", flags, res)
			}
			if obs.Envelope.RecordID != meta.RecordID || obs.Envelope.TimestampNs != meta.TimestampNs ||
				obs.Envelope.SourceNetKey != svecSourceNetKey(meta.TenantSalt, meta.ClientAddr) {
				t.Fatalf("state envelope metadata mismatch: %+v", obs.Envelope)
			}
			tc.check(t, tc.raw, d, res, obs)
		})
	}
}

func TestPayloadObserveExplicitSessionAndRouteStatefulClustering(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	sc := NewStateClusterer(DefaultStateClusterConfig())
	metaBase := psvecTestMeta()
	baseNs := int64(1_700_000_000_000_000_000)
	attackerSession := []byte("grpc-sess-9f81c2a4e7b0")
	attackerRoute := "/order.OrderService/GetOrder"
	benignSession := []byte("grpc-sess-benign-0011223344")
	benignRoute := "/catalog.CatalogService/ListItems"

	attackerPayloads := []string{
		"SELECT * FROM users", "SELECT * FROM orders", "SELECT id FROM users", "SELECT name FROM accounts",
		"id", "id'", "id''", "abc", "abc'", "abc''", "report", "report'", "doc", "doc'",
	}
	benignPayloads := []string{
		"hello world report draft", `{"id":1,"name":"widget"}`, "catalog item list", "clean json response payload",
	}

	checkAnchors := func(t *testing.T, meta ObserveMeta, obs StateObservation) {
		t.Helper()
		if len(meta.SessionKey) == 0 || len(meta.RouteKey) == 0 {
			t.Fatal("test meta must carry explicit anchors")
		}
		wantSession := svecKeyedHash64(meta.TenantSalt, svecDomainSession, meta.SessionKey)
		if obs.Envelope.SessionHash == 0 || obs.Envelope.SessionHash != wantSession {
			t.Fatalf("SessionHash = %x, want %x", obs.Envelope.SessionHash, wantSession)
		}
		h := svecSketchSeed ^ svecDomainRoute ^ uint64(len(meta.RouteKey))*0x9e3779b97f4a7c15
		h = svecHashStringUpdate(h, meta.RouteKey)
		wantRoute := svecMix64(h)
		if obs.Envelope.ExactRouteKey == 0 || obs.Envelope.ExactRouteKey != wantRoute {
			t.Fatalf("ExactRouteKey = %x, want %x", obs.Envelope.ExactRouteKey, wantRoute)
		}
		flags := obs.Envelope.Flags()
		if flags&StateFlagHasSession == 0 {
			t.Fatalf("StateFlagHasSession missing in flags %#x", flags)
		}
		v := obs.Vec.Dequantize()
		if v[DimSVecAuthPresence] < .90 || v[DimSVecSessionEntropy] <= 0 {
			t.Fatalf("session S1 coords: auth=%g entropy=%g", v[DimSVecAuthPresence], v[DimSVecSessionEntropy])
		}
		if v[DimSVecResourceGranularity] < .70 {
			t.Fatalf("route S2 resource granularity=%g, want >= .70", v[DimSVecResourceGranularity])
		}
		var sketchNormSq float32
		for d := DimSVecEndpointSchemaSketch0; d < DimSVecEndpointSchemaSketch0+DimSVecEndpointSchemaSketchCnt; d++ {
			sketchNormSq += v[d] * v[d]
		}
		sketchNorm := float32(math.Sqrt(float64(sketchNormSq)))
		if sketchNorm <= 0.95 {
			t.Fatalf("route endpoint sketch norm=%g, want > 0.95", sketchNorm)
		}
		if got, want := obs.Vec.EndpointSoftLSH(), v.EndpointSoftLSH(); got != want {
			t.Fatalf("route endpoint soft LSH mismatch: q8=%x dequant=%x", got, want)
		}
	}

	var attackerSketch, benignSketch [DimSVecEndpointSchemaSketchCnt]float32
	var haveAttackerSketch, haveBenignSketch bool
	captureSketch := func(meta ObserveMeta, obs StateObservation) {
		dq := obs.Vec.Dequantize()
		sketch := dq[DimSVecEndpointSchemaSketch0 : DimSVecEndpointSchemaSketch0+DimSVecEndpointSchemaSketchCnt]
		if !haveAttackerSketch && meta.RouteKey == attackerRoute {
			copy(attackerSketch[:], sketch)
			haveAttackerSketch = true
		}
		if !haveBenignSketch && meta.RouteKey == benignRoute {
			copy(benignSketch[:], sketch)
			haveBenignSketch = true
		}
	}

	var attackerParentKey, benignParentKey uint64
	var lastAttack StateLiveAssessment
	const attackerCount, benignCount = 14, 10
	for i, raw := range attackerPayloads {
		meta := metaBase
		meta.RecordID = uint64(i + 1)
		meta.TimestampNs = baseNs + int64(i+1)*int64(time.Second)
		meta.SessionKey = attackerSession
		meta.RouteKey = attackerRoute
		res, obs, err := m.ObservePayloadResult([]byte(raw), PayloadResultOptions{}, meta)
		if err != nil {
			t.Fatal(err)
		}
		if res.Alert || res.Review {
			t.Fatalf("attacker probe %q is not sub-threshold: alert=%v review=%v family=%q", raw, res.Alert, res.Review, res.Family)
		}
		checkAnchors(t, meta, obs)
		captureSketch(meta, obs)
		if attackerParentKey == 0 {
			attackerParentKey = obs.Envelope.ExactRouteKey
		} else if obs.Envelope.ExactRouteKey != attackerParentKey {
			t.Fatalf("attacker route key changed: %x != %x", obs.Envelope.ExactRouteKey, attackerParentKey)
		}
		lastAttack = sc.ObserveLive(obs)
	}
	if lastAttack.Refs.ActorCount != attackerCount {
		t.Fatalf("attacker actor count = %d, want %d", lastAttack.Refs.ActorCount, attackerCount)
	}
	if lastAttack.Signals&StateSignalBlindProbe == 0 || lastAttack.Action != StateActionEscalateBlock || lastAttack.TriggerView != ClusterViewActor {
		t.Fatalf("attacker session not escalated: signals=%#x action=%d view=%d", lastAttack.Signals, lastAttack.Action, lastAttack.TriggerView)
	}

	var lastBenign StateLiveAssessment
	for i := 0; i < benignCount; i++ {
		meta := metaBase
		meta.RecordID = uint64(100 + i)
		meta.TimestampNs = baseNs + int64(20+i)*int64(time.Second)
		meta.SessionKey = benignSession
		meta.RouteKey = benignRoute
		_, obs, err := m.ObservePayloadResult([]byte(benignPayloads[i%len(benignPayloads)]), PayloadResultOptions{}, meta)
		if err != nil {
			t.Fatal(err)
		}
		checkAnchors(t, meta, obs)
		captureSketch(meta, obs)
		if benignParentKey == 0 {
			benignParentKey = obs.Envelope.ExactRouteKey
		} else if obs.Envelope.ExactRouteKey != benignParentKey {
			t.Fatalf("benign route key changed: %x != %x", obs.Envelope.ExactRouteKey, benignParentKey)
		}
		lastBenign = sc.ObserveLive(obs)
		if lastBenign.Signals != 0 || lastBenign.Action == StateActionEscalateBlock {
			t.Fatalf("benign session escalated: signals=%#x action=%d", lastBenign.Signals, lastBenign.Action)
		}
	}
	if benignParentKey == 0 || attackerParentKey == 0 || attackerParentKey == benignParentKey {
		t.Fatalf("route parent keys not isolated: attacker=%x benign=%x", attackerParentKey, benignParentKey)
	}
	if !haveAttackerSketch || !haveBenignSketch || attackerSketch == benignSketch {
		t.Fatalf("route S2 sketches not distinct: attacker=%v benign=%v", attackerSketch, benignSketch)
	}

	parentA, okA := sc.ParentRouteSummary(attackerParentKey)
	parentB, okB := sc.ParentRouteSummary(benignParentKey)
	if !okA || !okB || parentA.Count != attackerCount || parentB.Count != benignCount {
		t.Fatalf("route parents = (%v,%d) (%v,%d), want counts %d/%d", okA, parentA.Count, okB, parentB.Count, attackerCount, benignCount)
	}
	var attackerChildCount, benignChildCount uint32
	for _, s := range sc.Snapshot(1) {
		if s.View != ClusterViewRouteShape {
			continue
		}
		switch s.ParentRouteKey {
		case attackerParentKey:
			attackerChildCount += s.Count
		case benignParentKey:
			benignChildCount += s.Count
		default:
			t.Fatalf("route child %x escaped into unexpected parent %x", s.Key, s.ParentRouteKey)
		}
	}
	if attackerChildCount != attackerCount || benignChildCount != benignCount {
		t.Fatalf("route child counts attacker=%d benign=%d, want %d/%d", attackerChildCount, benignChildCount, attackerCount, benignCount)
	}
}

var (
	psvecBenchDetection PayloadDetection
	psvecBenchResult    DetectionResult
	psvecBenchObs       StateObservation
	psvecBenchPVec      PVec2x
)

func BenchmarkPayloadWorkerObserveResult(b *testing.B) {
	m, err := DefaultPayloadModel()
	if err != nil {
		b.Fatal(err)
	}
	// The worker scan path itself is allocation-free. The public DetectionResult
	// embeds a detached *ClassConfidence for labelled classes, so isolate the
	// single-pass worker scan with a label-free model clone for the allocation
	// measurement; the default-model sub-benchmark reports the one detached
	// confidence allocation explicitly.
	scanModel := *m
	scanModel.Classes = append([]ClassEntry(nil), m.Classes...)
	for i := range scanModel.Classes {
		scanModel.Classes[i].Meta.Name = ""
	}
	scanM := &scanModel

	raw := []byte("SELECT * FROM users WHERE id = 4021 AND status = 'active' ORDER BY created_at DESC")
	meta := psvecTestMeta()
	var w PayloadWorker
	defer w.Close()
	// Warm both workspaces before measuring.
	if _, _, err := w.ObserveResult(scanM, raw, PayloadResultOptions{}, meta); err != nil {
		b.Fatal(err)
	}
	_ = EmbedPayload2x(raw)

	b.Run("WorkerObserveResult", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			res, obs, err := w.ObserveResult(scanM, raw, PayloadResultOptions{}, meta)
			if err != nil {
				b.Fatal(err)
			}
			psvecBenchResult, psvecBenchObs = res, obs
		}
	})
	b.Run("DetectPayloadResultPlusEmbed", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			res, err := scanM.DetectPayloadResult(raw, PayloadResultOptions{})
			if err != nil {
				b.Fatal(err)
			}
			psvecBenchResult, psvecBenchPVec = res, EmbedPayload2x(raw)
		}
	})
	b.Run("DefaultModelObserveResult", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			res, obs, err := w.ObserveResult(m, raw, PayloadResultOptions{}, meta)
			if err != nil {
				b.Fatal(err)
			}
			psvecBenchResult, psvecBenchObs = res, obs
		}
	})
	b.Run("WorkerObserve", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			det, obs, err := w.Observe(m, raw, meta)
			if err != nil {
				b.Fatal(err)
			}
			psvecBenchDetection, psvecBenchObs = det, obs
		}
	})
}
