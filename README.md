<p align="center">
  <img src="site/assets/img/hero-banner.svg" alt="SecVec — Wire-Speed Explainable Matryoshka Security Vectors, Non-Blocking Triage & Anti-DDoS Engine" width="900">
</p>

# SecVec

[![CI](https://github.com/yaklang/secvec/actions/workflows/ci.yml/badge.svg)](https://github.com/yaklang/secvec/actions/workflows/ci.yml)
[![Pages](https://github.com/yaklang/secvec/actions/workflows/deploy-pages.yml/badge.svg)](https://yaklang.io/secvec/)
[![Go Reference](https://pkg.go.dev/badge/github.com/yaklang/secvec.svg)](https://pkg.go.dev/github.com/yaklang/secvec)
[![Release](https://img.shields.io/github/v/release/yaklang/secvec?color=a8241c)](https://github.com/yaklang/secvec/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-E23B2E.svg)](LICENSE)

[Live Benchmark Monograph (`yaklang.io/secvec`)](https://yaklang.io/secvec/) · [256d Whitepaper (`docs/DIMENSIONS.md`)](docs/DIMENSIONS.md) · [FP/FN Audit (`docs/TRAINING_FP_FN_ANALYSIS.md`)](docs/TRAINING_FP_FN_ANALYSIS.md) · [Examples (`examples/`)](examples/README.md)

**SecVec** (`github.com/yaklang/secvec`) is a zero-GPU, zero-ONNX, single-binary Go security vectorization, lightweight classification, and anti-DDoS edge triage engine.

---

## Background

Running general-purpose text embeddings (BERT, MiniLM, ONNX) on live WAF, NDR, or MITM traffic breaks down in production for four reasons: millisecond-scale CPU latency, opaque black-box features, `1024B` truncation blind spots, and high false-positive rates on minified JavaScript (`.min.js`), source code, security writeups, and admin WAF rules.

SecVec solves this with a domain-native C99 + Go pipeline built on [`github.com/yaklang/minirehs`](https://github.com/yaklang/minirehs) (16-bucket Fat Teddy SIMD + Glushkov bit-parallel MVS + Ragel operator-chain automata). It encodes arbitrary-length payloads, multi-kilobyte documents, bilateral HTTP flows, and L4/TLS/NDR telemetry into compact, interpretable vectors with zero heap allocations on hot paths.

---

## Algorithm & Architecture

1. **Three-Tier Prefix-Identical Matryoshka Vector Space (`PVec(64) ⊂ PVec2x(128) ⊂ PVec4x(256)`)**
   - Each 64-dimension block is normalized independently (`TierUnitInto`), guaranteeing bit-exact prefix identity (`p4x.To2x() == p2x`, `p2x.ToPVec() == pvec`) and zero-retrain model cropping (`128d ↔ 64d / 256d`).
   - **`PVec2x (128d)` is `78.1%` white-box (`100/128`)**: morphology, encoding depth, 16 exploit families, fine-grained sub-primitives (`[64..75]`, `[84..87]` separating public URLs, Open Redirects, CRLF, JWT tamper, and SSRF), 6 benign genre suppressors (`[76..81]`), reclaimed traffic/evasion context (`[60..63]` for crawlers, recon scanners, ops configs, and Unicode splitting), HTTP bilateral context (`[88..119]`), plus 8d Paley Hadamard syntax spectrum and 20d N-gram sketch for clustering.
2. **Streaming Anti-DDoS Extraction (`gateDB` + L1d Chunking + `EdgeGuard`)**
   - A companion locationless bitmask automaton (`gateDB`, `NumAlwaysOn == 0`) eliminates C-layer match explosions under adversarial 64KB subchain floods (`36.9×` speedup).
   - Zero-copy L1d-resident streaming (`AnalyzeDocumentTopN`) scans 48KB–64KB bodies without `1024B` truncation, suppresses fenced code blocks in articles, localizes unfenced mid/tail needles to `[ByteStart, ByteEnd)`, and bails out early on `Top-N` high-density bombs.
   - `EdgeGuard` quarantines abusive source IPs inside a fixed `~320 KB` 64-shard set-associative table, cutting subsequent flood packets in `42.7 ns` [M1] / `116.0 ns` [Xeon].
3. **`.svmodel v3` Hybrid Neural + Multi-Prototype Head & C99 SIMD Acceleration**
   - Combines **Low-Rank DCN-v2 Cross (`R=16`) + 2-Layer ResSiLU (`96→64`) + Sub-Center ArcFace (`K=3`)** with **adaptive self-aggregating quality centers** (`222` prototypes across 29 payload classes) and open-set **`UnknownUnclassified`** abstention (refusing to force-classify unanchored outliers).
   - Loads pre-transposed weights into a single 64-byte-aligned C slab with pooled scratch (**`0 B/op, 0 allocs/op`**) and runtime-dispatched **C99 16-wide AVX2+FMA (`_mm256_fmadd_ps`)** on x86_64 / **NEON (`vfmaq_f32`)** on ARM64, while keeping `.svmodel v1/v2/v3` backward compatibility.

---

## Data Scale, Taxonomy & Training

The opt-in HTTP ingress example includes a trained, CPU-only WAF cascade. It scores parsed request fields individually and records whether the full 128d classifier ran. The accompanying corpus contains 400,000 fitting requests, 50,000 calibration requests, 50,000 route-held-out test requests and 30,063 external observations. Cross-source false positives limit its use for automatic blocking. [Serving and training example](examples/README.md#waf-ingress)

- **Training Corpus**: **`188,213` payload training rows in the embedded weights** (`94,302` Attack/Recon `[50.1%]` vs `93,911` Benign/Crawler `[49.9%]`) assembled from HuggingFace public security datasets, WAF bypass corpora, real search/AI crawlers (`robots.txt`, `sitemap.xml`, `llms.txt`, `/.well-known/*`), scanner probes, and hard benign business genres (`.min.js`, polyglot source code, fenced Markdown blogs, regex/Suricata/YARA rules, configs/logs). This count includes repeated training rows. Rebuilding at this scale requires the additional training JSONL supplied to `-extra-corpus`.
- **Taxonomy (`63` trained classes + open-set `UnknownUnclassified`)**:
  - **Payload (`29` + open-set)**: 17 CWE-mapped attack/recon classes (including `ReconScannerProbe` `CWE-200/T1595`) + 12 No-CWE benign anchors (including `BenignCrawlerBot`, `BenignRegexRule`, `BenignConfigLog`) + `UnknownUnclassified`.
  - **Full-Stack (`34`)**: `RequestClass` (8), `ResponseClass` (9), `TrafficClass` (8), and `WireClass` (9, 256d L4/TLS/NDR).
- **Artifact Size**: All 5 embedded `.svmodel` files total **`367.8 KB`** (`payload.svmodel v3.0` is `175.4 KB`).
- **Training Pipeline**: Pure-CPU C99 AVX2+FMA parallel mini-batch training using **3-Teacher → Single-Student Knowledge Distillation**, SWA, Logit Adjustment, Hard-Negative boosting, Warmup + Cosine LR, Matryoshka shared-prefix regularization, and temperature calibration. Full 188K retraining completes in **`3m55s`** on 2 vCPUs; online few-shot adaptation (`LearnIncrementalSlice`) runs in **`<1 ms`**, and unlabeled traffic can be discovered and audited via `ClusterAndTag2x` / `AuditClusters2x`.

---

### Reviewed training and calibration

When sampling the wild, external, and supplementary corpora, the generator reserves one row per source when the class budget permits. A reviewed JSONL can supply independently confirmed labels for cases rejected by the automatic feature filters. Each row takes `source`, `payload`, `label`, and `split` (`train` or `calibration`). Use a stable upstream source ID and a trained payload label. The optional `is_hard_negative` flag applies to benign examples.

Training rows enter the supervised corpus. Calibration rows fit the neural temperature against the final attack probability, including prototype fusion and open-set scoring. Include benign and attack outcomes in proportions representative of deployment. Repeated calibration observations retain their frequency. The generator checks recorded source groups, percent-decoded content, and exact 128d inputs for overlap before fitting. Keep a third set for the final comparison.

```sh
go run ./cmd/secvec-gen -reviewed-corpus reviewed.jsonl -out-dir ./candidate -skip-comparisons -skip-flow
go run ./examples/04_wild_github_audit -model ./candidate/payload.svmodel -split wild_holdout -show 0
```

Existing models can also use `model.CalibrateAttackTemperature(validation)`, which returns a fitted copy. `Evaluate` reports binary attack recall and the Brier score alongside family metrics and false positives.

### HTTP client identity data

The optional client identity corpus contains 129 distinct public User-Agent strings. Its training file contains 14 declared scanner identities and 73 crawler or monitor identities from 67 publisher groups. The other 31 groups contribute 7 scanner and 35 crawler identities to the holdout. Rows include the product name and a zero-based index in the pinned registry. Crawler labels use matching categorized fixtures. Scanner labels identify clients associated with active scanning. The observed string alone cannot authenticate the client or establish hostile intent. [Source registry (MIT)](https://github.com/monperrus/crawler-user-agents/blob/9bb63c8927da01eea29e3ee0c75f9289e7dfaaad/crawler-user-agents.json) · [Category reference](https://github.com/matomo-org/device-detector/blob/7553c89bc9bed626cae97f0fe7e6f6d4fdbef22c/Tests/fixtures/bots.yml) · [Dataset license](examples/datasets/crawler_identity.LICENSE)

```sh
go run ./cmd/secvec-gen -reviewed-corpus examples/datasets/crawler_identity_train.jsonl -out-dir ./candidate -skip-comparisons -skip-flow
go run ./examples/04_wild_github_audit -dataset examples/datasets/crawler_identity_holdout.jsonl -split wild_holdout -model ./candidate/payload.svmodel -show 0
```

### Interpreting ATT&CK mappings

The five model spaces reference 21 distinct Enterprise technique or sub-technique IDs across 11 tactics. Thirteen of the IDs match a directory in the 353-technique Atomic Red Team snapshot exactly. This comparison measures taxonomy overlap. Detection rates require labeled observations from the relevant sensor. `EnrichATTACK()` distinguishes the predicted family's `technique_basis` from its observed feature evidence and supplies `verification_cn` with corroborating data to collect. For example, a scanner identity can be checked against request history and an authorized scanner inventory. [ATT&CK Enterprise v20.1 data](https://github.com/mitre-attack/attack-stix-data/tree/a8db2f52eb933c9c99060c123e088b3326d3a607/enterprise-attack) · [Atomic Red Team catalog snapshot](https://github.com/redcanaryco/atomic-red-team/tree/a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6/atomics)

---

## Detection & Low-FPR Results

The table gives the v0.2.5 release results. The payload holdout has 735 variants from 127 seed templates. HTTP and Wire holdouts exercise generated scenarios. The wild split holds out individual records and shares some upstream sources with training.

| Evaluation Suite | Scope | Detection / Accuracy | Exact CWE Family | Benign FPR | Highlights |
| --- | :---: | :---: | :---: | :---: | --- |
| **Payload template holdout (`29` classes)** | `735` | **`99.32%` Acc** | Macro-F1 **`0.9922`** | **`0.00%`** (`0/285`) | Hard-Neg FPR **`0.00%`** (`0/175`); `Downgrade(64d)` `97.96%` / `0.00%` FPR |
| **HTTP Flow & L4 Wire Holdouts (`4` models)** | `1,084` | **`100.00%` Acc** | Macro-F1 **`1.0000`** | **`0.00%`** | Request, Response, Traffic (128d) & Wire (256d) |
| **`wild_holdout` (GitHub/CVE + Hard Genres)** | `3,554` | **`93.45%`** (`1,597/1,709`) | **`84.79%`** | **`0.38%`** (`7/1,845`) | `source_code` & `structured` **`0.00%`** FPR; `5–48KB` needles **`98.5%`** det / **`98.0%`** loc |
| **Admin Rules, Logs & Anti-Smuggling** | `102` | **`100.00%`** (`32/32`) | — | **`0.00%`** (`0/70`) | `40/40` WAF/YARA regex + `30/30` configs No-CWE; `32/32` wrapper bypasses caught |
| **Wallarm GoTestWAF (Unseen)** | `114` atk / `47` ben | **`98.25%`** | **`86.84%`** | **`0.00%`** (`0/47`) | CMDi / CRLF / SQLi / LFI / LDAP all `100%`, XSS `98.18%` |
| **Nemesida WAF Bypass (Unseen)** | `511` atk / `7` ben | **`95.50%`** | **`83.95%`** | **`0.00%`** (`0/7`) | CMDi / LFI / SQLi / SSTI all `100%` |
| **Official HuggingFace Test (5 datasets)** | `10,160` | `74.71%` *(incl. prose jailbreaks)* | `72.28%` | **`0.56%`** (`16/2,850`) | **Binary Precision `99.71%`** · **`T3+T4` Precision `99.90%`** (`5/2,850` FP) |

---

## Performance Benchmarks (`CGO_ENABLED=1`)

| Benchmark Operation | Intel Xeon 2.3GHz (`v3.0` AVX2+FMA) | Apple M1 Ultra (`arm64`) | Hot-Path Allocations |
| --- | :---: | :---: | :---: |
| **`EdgeGuardShortCircuitDDoS`** (quarantined IP) | **`116.0 ns`** (`8.62M QPS/core`) | **`42.73 ns`** (`23.4M QPS/core`) | **`0 B/op · 0 allocs/op`** |
| **`Predict2xFastZeroAlloc`** (29-cls DeepV3 + 222 protos) | **`9.08 µs`** (`110.2K QPS/core`) | **`4.59 µs`** *(v2 ref)* | **`0 B/op · 0 allocs/op`** |
| **`Predict2xRichExplain`** (TopK + drivers + explanation) | **`16.20 µs`** (`61.7K QPS/core`) | `6.89 µs` *(v2 ref)* | `2,080 B/op · 18 allocs/op` |
| **`Short512EmbedAndPredictFast`** (embed + classify) | `27.77 µs` (`36K QPS/c` · 2c `59K`) | `10.41 µs` (`1.35M QPS` @ 16c) | **`0 B/op · 0 allocs/op`** |
| **`Streaming64KClean`** (`64KB .min.js` full scan) | 2c **`547 Mbps`** (`68.4 MB/s`) | 20c **`11.20 Gbps`** (`1.40 GB/s`) | **`0 B/op · 0 allocs/op`** |
| **`Streaming64KDenseAttackTopN`** (`64KB` bomb Top-3) | 2c **`703 Mbps`** (`87.9 MB/s`) | 20c **`21.85 Gbps`** (`2.73 GB/s`) | `1,793 B/op · 1 alloc/op` |
| **`Streaming64KSubchainFlood`** (adversarial flood) | 2c **`602 Mbps`** (`75.2 MB/s`) | 20c **`11.04 Gbps`** (`1.38 GB/s`) | **`0 B/op · 0 allocs/op`** |

---

## Quick Usage

Requires Go 1.22+ with `CGO_ENABLED=1` (default; all C99 SIMD/MVS sources are embedded with zero external system libraries):

```bash
go get github.com/yaklang/secvec@latest
```

```go
package main

import (
	"fmt"
	"time"

	"github.com/yaklang/secvec"
)

func main() {
	pm, _ := secvec.DefaultPayloadModel()
	eg, _ := secvec.NewEdgeGuard(secvec.DefaultEdgeGuardConfig()) // fixed ~320 KB RAM

	ip := "203.0.113.42"
	payload := []byte("10086' UNION ALL SELECT username,password FROM users-- ")

	// 1. Anti-DDoS IP guard (~42.7 ns M1 / 116 ns Xeon zero-alloc cutoff for quarantined IPs)
	dec := eg.InspectPayload(ip, payload)
	if dec.FastShortCircuit {
		return
	}
	if dec.ShouldReport {
		rep := dec.BuildReport(time.Now())
		fmt.Printf("[EdgeGuard] ip=%s reason=%s cwe=%s score=%.1f\n", rep.IP, rep.Reason, rep.PrimaryCWE, rep.WindowScore)
	}

	// 2. Zero-allocation 128d embedding + DeepV3 classification (0 B/op, 0 allocs/op)
	v2 := secvec.EmbedPayload2x(payload)
	fast := pm.PredictFast2x(v2)
	fmt.Printf("label=%s cwe=%s tier=%s cred=%.2f\n", fast.Label, fast.CWE, fast.TriageTier(), fast.Credibility)

	// 3. Expand white-box drivers & MITRE ATT&CK lazily only for high-credibility tiers
	if fast.TriageTier() >= secvec.TierHigh {
		full := pm.Predict2x(v2)
		att := full.EnrichATTACK()
		fmt.Printf("attack=%s (%s) drivers=%d\n", att.TechniqueID, att.TacticID, len(full.TopDrivers))
	}
}
```

### Extending, Clustering & Reproducing

```bash
# Run full race-enabled test suite (holdout quality gates, anti-smuggling, C99/Go parity, doc sync)
CGO_ENABLED=1 go test -race -count=1 ./...

# Evaluate 3,554 wild_holdout records, including 200 long-document needles
CGO_ENABLED=1 go run ./examples/04_wild_github_audit -split=wild_holdout

# Run single/multi-core zero-alloc benchmarks
CGO_ENABLED=1 go test -run='^$' -bench='Benchmark(Predict2xFastZeroAlloc|Short512|Streaming64K|EdgeGuard)' -benchmem .

# Train custom models, incremental <1ms updates, clustering & HTTP/Wire pipelines: see examples/01..05
```

---

## Recommended Production Usage

> **SecVec is designed as a non-blocking risk-scoring, alert-triage, anti-DDoS IP profiling, and clustering engine — not a standalone single-boolean inline hard blocker.**

We recommend integrating SecVec along four patterns:

1. **Shadow / Sidecar WAF & API Triage via `TriageTier()`**:
   - **`T4_Critical` (`>= 0.90`) & `T3_High` (`[0.80, 0.90)`)**: Route straight to real-time SOC alerts or combine with exact grammar parsers / WAF rules for enforcement (`99.90%` precision on 10.1K unseen HuggingFace tests; `99.94%` T4 precision on 31.8K OOD traffic).
   - **`T2_Review`**: Correlate with `AnalyzeHTTP` parameter location (`ParamHits`) and response anomalies (`RespStackTraceLeak`, `RespCmdEcho`, HTTP `500`) instead of blocking in isolation.
   - **`T1_LowNoise` & `UnknownUnclassified`**: Do not alert; store compact `128B` SQ8 vectors for offline `ClusterAndTag2x` campaign discovery.
2. **Edge Anti-DDoS & Recon Profiling (`EdgeGuard` + `WireClass`)**: Run `EdgeGuard.InspectPayload` at edge proxies to instantly quarantine `64KB` complexity-bomb senders and multi-CWE fuzzers without risking OOM or CPU amplification, while letting `BenignCrawlerBot` pass cleanly.
3. **Zero-Truncation Long-Body Inspection**: Use `AnalyzeDocumentTopN` on large JSON/form/Markdown uploads (`5KB–64KB+`) to pinpoint buried non-fenced exploits by exact `[ByteStart, ByteEnd)` without false-alerting on fenced PoCs or `.min.js` bundles.
4. **Continuous Local Adaptation**: Absorb tenant-specific allowlists or novel 0-day campaigns in `<1 ms` with `LearnIncrementalSlice` / `PromoteClusterSlices`, audit cluster boundaries with `AuditClusters2x`, and hot-swap `.svmodel` files via `atomic.Pointer`.

---

## License

MIT License · Built with [`github.com/yaklang/minirehs`](https://github.com/yaklang/minirehs) & [`yaklang`](https://github.com/yaklang/yaklang)
