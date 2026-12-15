<p align="center">
  <img src="site/assets/img/hero-banner.svg" alt="SecVec — Wire-Speed Explainable Matryoshka Security Vectors, Non-Blocking Triage & Anti-DDoS Engine" width="900">
</p>

# SecVec

[![CI](https://github.com/yaklang/secvec/actions/workflows/ci.yml/badge.svg)](https://github.com/yaklang/secvec/actions/workflows/ci.yml)
[![Pages](https://github.com/yaklang/secvec/actions/workflows/deploy-pages.yml/badge.svg)](https://yaklang.io/secvec/)
[![Go Reference](https://pkg.go.dev/badge/github.com/yaklang/secvec.svg)](https://pkg.go.dev/github.com/yaklang/secvec)
[![Release](https://img.shields.io/github/v/release/yaklang/secvec?color=a8241c)](https://github.com/yaklang/secvec/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-E23B2E.svg)](LICENSE)

[Live Benchmark Monograph (`yaklang.io/secvec`)](https://yaklang.io/secvec/) · [256d Whitepaper (`docs/DIMENSIONS.md`)](docs/DIMENSIONS.md) · [FP/FN Audit (`docs/TRAINING_FP_FN_ANALYSIS.md`)](docs/TRAINING_FP_FN_ANALYSIS.md) · [Data Cleaning & 1M Expansion SOP (`docs/DATA_CLEANING_AND_EXPANSION_GUIDE.md`)](docs/DATA_CLEANING_AND_EXPANSION_GUIDE.md) · [Examples (`examples/`)](examples/README.md)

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
3. **`.svmodel v3` Hybrid Neural + Branchless Oblivious GBDT + Multi-Prototype Engine & C99 SIMD Acceleration**
   - Combines **Low-Rank DCN-v2 Cross (`R=16`) + 2-Layer ResSiLU (`96→64`) + Sub-Center ArcFace (`K=3`)** with a **Matryoshka C99 Branchless Oblivious Decision Tree residual ensemble (`56×D5`, `leaf = (leaf << 1) | (x[f] > thr)`)**, **adaptive self-aggregating quality centers** (`304` prototypes across 29 payload classes, elastic scaling ready for 300k–1M+ corpora), and open-set **`UnknownUnclassified`** abstention.
   - First-half symmetric trees split strictly on `[0..63]` core dimensions so `Model.Downgrade(64)` natively retains `48` prefix trees (`97.01%` holdout acc, `0.9967` Attack Macro-F1) without retraining.
   - Single-pass Ragel + dimension optimization executes `EmbedPVec2x128` in **`5.93 µs`** (`0 allocs/op`) and `DissectHTTPFlow2x128` in **`9.71 µs`** (`7 allocs/op`, **`2.5×–2.7×`** faster than pre-v0.2.6).
   - Loads pre-transposed neural & tree slabs into a single 64-byte-aligned C memory block with pooled scratch (**`0 B/op, 0 allocs/op`**, C99 vs pure-Go confidence delta **`< 1e-4`**) and runtime-dispatched **C99 16-wide AVX2+FMA (`_mm256_fmadd_ps`)** on x86_64 / **NEON (`vfmaq_f32`)** on ARM64, while keeping `.svmodel v1/v2/v3` backward compatibility.
4. **Production GA Hardening (`v0.2.7`): Online Anti-Smuggling Allowlist Veto, Deep-Water HTTP De-Obfuscation & Fuzz/ASan Gates**
   - **Verified Allowlist Prototypes (`LearnVerifiedAllowlistSlice`)**: instant online false-positive veto (`0 allocs/op`, C99/Pure-Go parity, `Downgrade(64)`/`.svmodel v3` persisted) protected by a 3-layer differential anti-smuggling lock (zero elevated exploit primitives, bounded breakout/length delta, and `>= 0.88` byte 3/4-gram JL sketch coherence).
   - **Deep-Water HTTP Protocol De-Obfuscation**: zero-dependency RFC 9112 `Transfer-Encoding: chunked` de-chunking (with micro-chunk WAF-evasion detection), pooled `Content-Encoding: gzip / deflate` + raw RFC 1950 zlib bounded decompression (`64 KB` Zip-Bomb cap), hardened `multipart/form-data` boundary & polyglot dissection, `UTF-16LE/BE` & `UTF-7` evasion normalization, GraphQL batch arrays, and `application/grpc-web` (`+proto` / `+json` / compressed frames) extraction.
   - **Multi-Site Stratified Calibration & Continuous Fuzz/ASan/ARM64 CI**: `BalanceSiteCalibrationWeights` for multi-tenant Neyman-Pearson/Brier calibration, plus 4 native Go fuzz targets (`FuzzEmbedPayload2x`, `FuzzDissectHTTP`, `FuzzAnalyzeDocumentTopN`, `FuzzDecodeModel`), Clang AddressSanitizer (`-asan`), and native `ubuntu-24.04-arm` NEON parity CI gates.
5. **Declarative Merged Ragel Single-Pass Embedding (`v0.2.8`): 6 Merged State-Machine Modules & Zero Imperative Rescans**
   - Compiles all payload/document rules as **6 declarative `ragel.Module`s** (`exploit_chains`, `morphology`, `uri_ssrf`, `regex_defensive`, `config_structured_log`, `doc_context`) via `minirehs/ragel.CompileMergedWithOptions` (prefix tries + merged `ParallelDFA`s with `DeadDFAState` fast-skip) executed in **one forward byte walk** (`Program.ScanStream`, **`0 allocs/op`**).
   - Eliminates `"bytes"` imports and imperative `strings.Contains` / `HasPrefix` / `Index` rescans across the payload/document embedding pipeline (enforced at AST level by `TestZeroImperativeStringRescans`), orthogonalizes `dim[65]` (`Dim2xSubSQLiTimeError`), and adds JSON-LD (`@context` + `schema.org`) deserialization FP guards.
6. **WCP 2025–2026 & Live Shadow-WAF Hardening (`v0.2.9–v0.2.10`): Real-Traffic FPR Collapse, Log4Shell/Shellshock Fixes & 144K Red-Blue Retrain**
   - **WCP Legitimate FPR Collapse**: Word-bounded `=//` redirect keys, individual cookie dissection (#25–#64 without `;` overflow soup), JSON-escaped `https:\/\/` & Parse.ly XPath guards, narrowed GraphQL `__typename` (`__type(` only), bounded `127.0.0.1` / `0.0.0.0` IP boundaries (eliminating `Chrome/1x0.0.0.0` UA SSRF FPs), and Red-Blue corpus retraining across 6 real-world benign web distributions (Adobe Analytics `s_pers`/`D%3Dc11`, pipe/backtick KV `CRQS`, CSS media queries `fuiMatchMedia`, Lucene/Shopify `OR/AND` search, Akamai/Tealeaf/CSA telemetry) cut WCP Legitimate FPR **`9.18% → 2.50%`** pre-retrain and **`-87.1%`** further on the remaining benign distributions (`31/588 → 4/588 = 0.68%`).
   - **High-Impact Exploit & Secret-Path Coverage**: Fixed single-slash & obfuscated Log4Shell JNDI recall on WCP (**`65.45% → 99.09%`**), Shellshock (**`83.33% → 100.00%`**), CmdExe (**`76.82% → 94.00%`**), and added unambiguous cloud/SSH/VCS/config secret-file probes (`/.ssh/id_ed25519`, `/.aws/`, `/.config/gcloud/`, `/.git/*`, `/.git-credentials`, `/config/secrets.yml`, `/config/database.yml`, `/parameters.yml`, `/server.key`, `/actuator/env|heapdump`).

---

## Data Scale, Taxonomy & Training

- **Training & Calibration Corpus (`v0.2.10`)**: **`144,206` hygiene-verified `128d` payload training vectors** (29 classes, `54.5%` attack/recon / `45.5%` benign/crawler) + **`7,314` strictly source-isolated calibration rows** + **`14,114` route-isolated bilateral HTTP transactions** (`11,228` train / `2,886` unseen-route holdout), curated via zero-leakage holdout quarantine (`27,165` quarantined hashes + exact 128d vector split isolation), Red-Blue adversarial synthesis, and CWE/ATT&CK cross-validated LLM auditing (`cmd/secvec-clean`; see [`docs/DATA_CLEANING_AND_EXPANSION_GUIDE.md`](docs/DATA_CLEANING_AND_EXPANSION_GUIDE.md)).
- **Taxonomy (`63` trained classes + open-set `UnknownUnclassified`)**:
  - **Payload (`29` + open-set)**: 17 CWE-mapped attack/recon classes (including `ReconScannerProbe` `CWE-200/T1595`) + 12 No-CWE benign anchors (including `BenignCrawlerBot`, `BenignRegexRule`, `BenignConfigLog`) + `UnknownUnclassified`.
  - **Full-Stack (`34`)**: `RequestClass` (8), `ResponseClass` (9), `TrafficClass` (8), and `WireClass` (9, 256d L4/TLS/NDR).
- **Artifact Size**: All 5 embedded `.svmodel` files total **`659.6 KB`** (`675,393 B`; `payload.svmodel v3.0` is **`358.8 KB`** with `304` quality centers and `56×D5` oblivious trees).
- **Training Pipeline**: Pure-CPU C99 AVX2+FMA / NEON parallel mini-batch training using **3-Teacher → Single-Student Knowledge Distillation**, Confusion-Aware Asymmetric Repulsion Loss, SWA, Logit Adjustment, **2nd-Order Newton Oblivious GBDT residual boosting**, Matryoshka shared-prefix regularization, and dual-stage **Brier Temperature + Neyman-Pearson Zero-Added-FP Bias Calibration**. Retraining `payload.svmodel` on all `144,206` rows completes in **`~35s`** on pure CPU; online few-shot adaptation (`LearnIncrementalSlice`) runs in **`<1 ms`**, and unlabeled traffic can be discovered and audited via `ClusterAndTag2x` / `AuditClusters2x`.

---

### Reviewed training and calibration

When sampling the wild, external, and supplementary corpora, the generator reserves one row per source when the class budget permits. A reviewed JSONL can supply independently confirmed labels for cases rejected by the automatic feature filters. Each row takes `source`, `payload`, `label`, and `split` (`train` or `calibration`). Use a stable upstream source ID and a trained payload label. The optional `is_hard_negative` flag applies to benign examples.

Training rows enter the supervised corpus. Calibration rows fit the neural temperature against the final attack probability, including prototype fusion and open-set scoring. Include benign and attack outcomes in proportions representative of deployment. Repeated calibration observations retain their frequency. The generator checks recorded source groups, percent-decoded content, and exact 128d inputs for overlap before fitting. Keep a third set for the final comparison.

```sh
go run ./cmd/secvec-gen -reviewed-corpus reviewed.jsonl -out-dir ./candidate -skip-comparisons -skip-flow
go run ./examples/04_wild_github_audit -model ./candidate/payload.svmodel -split wild_holdout -show 0
```

Existing models can also use `model.CalibrateAttackTemperature(validation)` and `model.CalibrateNeymanPearsonBiases(validation)` (zero added benign/hard-negative FP constraint), both returning fitted copies. For ingesting 300k–1M+ proprietary or external JSONL logs with Margin-Aware Coreset Dedup (`-coreset-dedup`) and CWE/ATT&CK cross-validation (`cmd/secvec-clean`), see [`docs/DATA_CLEANING_AND_EXPANSION_GUIDE.md`](docs/DATA_CLEANING_AND_EXPANSION_GUIDE.md).

### HTTP client identity data

The optional client identity corpus contains 129 distinct public User-Agent strings. Its training file contains 14 declared scanner identities and 73 crawler or monitor identities from 67 publisher groups. The other 31 groups contribute 7 scanner and 35 crawler identities to the holdout. Rows include the product name and a zero-based index in the pinned registry. Crawler labels use matching categorized fixtures. Scanner labels identify clients associated with active scanning. The observed string alone cannot authenticate the client or establish hostile intent. [Source registry (MIT)](https://github.com/monperrus/crawler-user-agents/blob/9bb63c8927da01eea29e3ee0c75f9289e7dfaaad/crawler-user-agents.json) · [Category reference](https://github.com/matomo-org/device-detector/blob/7553c89bc9bed626cae97f0fe7e6f6d4fdbef22c/Tests/fixtures/bots.yml) · [Dataset license](examples/datasets/crawler_identity.LICENSE)

```sh
go run ./cmd/secvec-gen -reviewed-corpus examples/datasets/crawler_identity_train.jsonl -out-dir ./candidate -skip-comparisons -skip-flow
go run ./examples/04_wild_github_audit -dataset examples/datasets/crawler_identity_holdout.jsonl -split wild_holdout -model ./candidate/payload.svmodel -show 0
```

### Interpreting ATT&CK mappings

The five model spaces reference 21 distinct Enterprise technique or sub-technique IDs across 11 tactics. Thirteen of the IDs match a directory in the 353-technique Atomic Red Team snapshot exactly. This comparison measures taxonomy overlap. Detection rates require labeled observations from the relevant sensor. `EnrichATTACK()` distinguishes the predicted family's `technique_basis` from its observed feature evidence and supplies `verification_cn` with corroborating data to collect. For example, a scanner identity can be checked against request history and an authorized scanner inventory. [ATT&CK Enterprise v20.1 data](https://github.com/mitre-attack/attack-stix-data/tree/a8db2f52eb933c9c99060c123e088b3326d3a607/enterprise-attack) · [Atomic Red Team catalog snapshot](https://github.com/redcanaryco/atomic-red-team/tree/a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6/atomics)

---

## Detection & Low-FPR Results (`v0.2.10`)

The table reports the verified **`v0.2.10`** results across strictly quarantined built-in holdouts, route-isolated external bilateral HTTP flow holdouts, untouched `wild_holdout` GitHub/CVE/code/article suites, WCP 2025–2026 (`openappsec/waf-comparison-project`), and a 60-minute live production shadow-WAF soak.

| Evaluation Suite | Scope | Detection / Accuracy | Exact CWE Family | Benign FPR | Highlights |
| --- | :---: | :---: | :---: | :---: | --- |
| **Payload template holdout (`29` classes)** | `735` | **`99.18%` Acc** (`99.78%` bin recall) | Macro-F1 **`0.9927`** (Atk **`0.9987`**) | **`0.00%`** (`0/285`) | Hard-Neg FPR **`0.00%`** (`0/175`); `Downgrade(64d)` **`97.01%`** Acc / **`0.9967`** Atk F1 (`48` prefix trees) |
| **HTTP Flow & L4 Wire Built-in Holdouts** | `1,084` | **`100.00%` Acc** | Macro-F1 **`1.0000`** | **`0.00%`** | Request, Response, Traffic (128d V3+GBDT) & Wire (256d) |
| **Route-Isolated External HTTP Flows** | `2,886` flows | **`99.22%–100.00%` Acc** | Macro-F1 **`0.9927–1.0000`** | **`0.00%`** | Resp & Traffic **`100.00%`**; Request **`99.22%`** (`100%` attack recall, `0` hard-neg FP) |
| **`wild_holdout` (GitHub/CVE + Hard Genres)** | `3,554` | **`94.68%`** (`1,618/1,709`) | **`87.89%`** (`1,502/1,709`) | **`0.22%`** (`4/1,845`) | `source_code`, `prose` & `structured` **`0.00%`** FPR; `.min.js` **`0.37%`** (`2/542`); `5–48KB` needles **`98.00%`** (`196/200`) |
| **WCP 2025–2026 (`waf-comparison-project`)** | `73,924` atk / `52,348` leg | **`93.69%`** (`69,260/73,924`) | Log4Shell **`99.09%`** · Shellshock **`100%`** | **`2.50%`** *(code)* → **`-87.1%`** *(retrain)* | CmdExe **`94.00%`**, XSS **`99.37%`**; held-out WCP benign FP cut **`5.27% → 0.68%`** (`4/588`) |
| **Admin Rules, Logs & Anti-Smuggling** | `102` | **`100.00%`** (`32/32`) | — | **`0.00%`** (`0/70`) | `40/40` WAF/YARA regex + `30/30` configs No-CWE; `32/32` wrapper bypasses caught |
| **Live Shadow-WAF 60m Production Soak** | `47,431` reqs / `1.39M` pkts | **`99.96%`** alert precision | `13,426/13,431` TP (LLM audited) | **`0.000%`** SecVec FP | `0.8%–3.6%` Edge CPU under blind-SQLi flood; GraphQL `__typename` & Chrome UA FPs eliminated |

---

## Performance Benchmarks (`CGO_ENABLED=1`, `v0.2.10`)

| Benchmark Operation | Apple M1 Ultra (`v0.2.10` `arm64` NEON) | Intel Core i5-13490F (`x86_64` AVX2+FMA Ref) | Hot-Path Allocations |
| --- | :---: | :---: | :---: |
| **`EdgeGuardShortCircuitDDoS`** (quarantined IP) | **`42.7 ns`** *(1c)* / **`212.5 ns`** *(20c cont.)* | **`111.5 ns`** (`8.97M QPS/core`) | **`0 B/op · 0 allocs/op`** |
| **`CascadeFunnelFastScalar`** (0-CGO scalar gate) | **`0.96 µs`** (`1.04M QPS/core`) | **`1.17 µs`** (`852K QPS/core`) | `896 B/op · 2 allocs/op` *(pipeline)* |
| **`Predict2xFastZeroAlloc`** (DeepV3 + 56×D5 GBDT + 304 protos) | **`4.50 µs`** (`222K QPS/core`) | **`3.52 µs`** (`284K QPS/core`) | **`0 B/op · 0 allocs/op`** |
| **`EmbedPVec64` / `EmbedPVec2x128`** (Ragel single-pass 128d) | **`6.26 µs` / `5.93 µs`** (`169K QPS/core`) | **`9.86 µs` / `9.80 µs`** *(pre-v0.2.8)* | **`0 allocs/op`** |
| **`Short512EmbedAndPredictFast`** (embed + hybrid classify) | **`7.97 µs`** (`125.5K QPS/core`) | **`8.47 µs`** (`118K QPS/core`) | **`0 allocs/op`** |
| **`DissectHTTPFlow2x128`** (single-pass HTTP + param vectors) | **`9.71 µs`** (`103K flows/s/core`) | **`10.67 µs`** (`93.7K flows/s/core`) | **`7,694 B/op · 7 allocs/op`** *(down from 75)* |
| **`AnalyzeHTTPFullFlow`** (params + Req/Resp/Traffic 3-model) | **`57.77 µs`** (`17.3K flows/s/core`) | **`56.63 µs`** (`17.7K flows/s/core`) | **`20.5 KB/op · 95 allocs/op`** *(down from 203)* |
| **`Long32KBDocumentScan`** (`32KB` doc Ragel single-pass) | **`72.34 MB/s`** (`450 µs`) | — | **`0 allocs/op`** |
| **`Streaming64KClean` / `DenseAttackTopN`** (`64KB` L1d, 20c) | **`8.89 Gbps` / `27.30 Gbps`** (`1.11–3.41 GB/s`) | 2c **`547–703 Mbps`** | **`0 allocs/op`** *(clean)* |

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

### Detecting a payload without HTTP context

Use `DetectPayload` on a 64d or 128d payload model for one decision over
arbitrary bytes. Existing embedding and prediction APIs remain available.

```go
model, err := secvec.DefaultPayloadModel()
if err != nil {
    return err
}
r, err := model.DetectPayload(raw)
if err != nil {
    return err
}
if r.Alert && r.Evidence.Localized {
    e := r.Evidence
    fmt.Println(r.Family, r.Risk, e.ByteStart, e.ByteEnd, e.Decoded)
}
```

Check `Incomplete` and `Review` before allowing a non-alert. Empty input
requires review. `Risk` measures evidence strength on a 0–1 scale.
`Prediction` describes the winning segment. Use `Alert` and `Family` for
the document verdict. Offsets refer to the original bytes, start inclusive
and end exclusive. A span without `Localized` covers the winning segment.

`PayloadFromBinary` indicates that the only supporting primitive came
from a control-byte heuristic in an opaque region. The original prediction
is still available. The scan covers the supplied bytes. It does not unpack
archives, decompress payloads or attest to the safety of their contents.

The detector partitions the document at syntax boundaries and runs Ragel
once per disjoint segment. It accounts for all bytes, including repeated
and binary content. The legacy lexical classifier can sample up to 96
positions per segment. Evidence chains do not cross segment boundaries.
The short-input context model has its own schema and training inputs.
See [the offline trainer](cmd/secvec-payload-context/fit.py) and
[its versioned input hashes](cmd/secvec-payload-context/v1.json).

### Inspecting content while detecting attacks

`EmbedContent(raw)` returns a 96-coordinate `ContentVector` for a
nonempty region. To inspect a document during detection, subscribe to
the segments already scanned by the model.

```go
r, err := model.DetectPayloadWithContent(raw, secvec.ContentCompact,
    func(offset int, p secvec.ContentProfile) {
        scores, err := p.Vector.Scores()
        if err == nil {
            fmt.Println(offset, p.Bytes, p.Shape, scores[secvec.ContentSource])
        }
    })
if err != nil {
    return err
}
fmt.Println(r.Alert, r.Review, r.Incomplete)
```

`ContentCompact` projects existing counters and syntax matches.
`ContentDetailed` collects additional script, word, punctuation,
window and decoding statistics. Both modes use the same 63 classifier
inputs. The independent heads can report overlapping genres. Their
strengths depend on the training distribution and carry no permission
to pass. A quoted path in prose and an assertion in code require
additional structural checks before they can explain a lexical match.
The legacy embedding, classifier and model formats remain unchanged.
The [offline training tool](cmd/secvec-content-audit/fit.py) verifies
input digests, partition boundaries and upstream exclusion records.
`Scores()` uses `ContentV2`. Use `ScoresAt(secvec.ContentV1)` to reproduce
the original classifier on the same vector. The [content](cmd/secvec-content-audit/fit.py)
and [payload context](cmd/secvec-payload-context/fit.py) tools support
`--verify-v1` and `--verify-v2` with the corresponding private inputs.

### Optional HTTP field scoring

The independent HTTP classifier uses the first 120 dimensions of the request-only
`HTTPParamVector`. Existing payload, request, response, traffic and wire models
keep their own schemas. `AnalyzeHTTP` and `AnalyzeFullStack` retain their original
behavior. To opt in, load the field model once and reuse it across goroutines.

```go
fields, err := secvec.DefaultHTTPParamModel()
if err != nil {
    return err
}
report := engine.AnalyzeHTTPWithParamModel(request, response, meta, fields)
for i, prediction := range report.Fields {
    param := report.Legacy.Dissection.Params[i]
    fmt.Println(param.Location, param.Name, prediction.Score, prediction.IsAttack)
}
```

`Legacy` contains the complete original report. `Alert` preserves request-model
alerts and T3/T4 hits. Lower tiers without supporting field evidence may move
to `Review`. Keep the review queue when evaluating recall. A new field alert
requires a high score and local risk evidence. Scores rank fields and do not
estimate a site's attack prevalence. For field-only scoring, use
`DissectHTTPParamsInto` and `fields.Predict(&vectors[i])`.

The [field extractor](cmd/secvec-http-param/main.go) accepts one explicitly
labelled field per JSONL record. The [offline trainer](cmd/secvec-http-param/train.py)
fits six prefix widths, calibrates each on a separate split and supports
`--drop-groups 120` for retraining with one HTTP feature group removed at a time.

### Experimental HTTP region selection

The `minirehs_regions` build tag enables `SelectHTTPRegionsInto` and the
inline HTTP detector. The module pins the compatible scanner. Use the
same build tag when building an application that calls these APIs.

```sh
go test -tags minirehs_regions ./...
```

Use one workspace per worker. Import `github.com/yaklang/minirehs/ragel`
for the two budget types. Here is an example for offline evaluation.

```go
model, err := secvec.DefaultHTTPParamModel()
if err != nil {
    return err
}
var w secvec.HTTPRegionWorkspace
defer w.Close()
cfg := secvec.HTTPRegionConfig{
    Limits: ragel.RegionLimits{MaxRegions: 1024, MaxBytes: 128 << 10},
    Selection: ragel.RegionSelection{MinK: 2, MaxK: 32, ExpandAt: 0.05},
    Model: model,
}
report, err := secvec.SelectHTTPRegionsInto(request, cfg, &w)
if err != nil {
    return err
}
for i := range report.Fields {
    f := &report.Fields[i]
    fmt.Println(f.Index, f.Location, f.Rank, f.Prediction.Score)
}
```

* N bounds the fields and total field bytes accepted across locations.
  An oversized field is skipped whole. A zero limit removes that bound.
  HTTP framing and content decoding have separate limits. Bound request
  size at ingress. Inspect `Stats.Incomplete` and `Stats.OmittedFields`.
* The parser frames values before Ragel processes nontrivial payloads in
  independent lanes. Ordinary cookie keys supply context separately from
  their values. Admitted values contribute to peer features. Same-score
  ties follow field order. The screening path can also collect type-like
  names as `Identifier` regions. They use remaining field and selection
  capacity after values. These supplementary regions are excluded from
  the global value aggregate and the existing value classifiers.
* K controls how many 128-dimensional vectors to finish and optionally
  classify. A nil model returns just vectors and ranks. Set only `MaxK`
  for fixed K, or leave `Selection` empty to return all fields. The
  example keeps the best two when available, then expands to at most 32.
  `ExpandAt` is a rank threshold, independent of prediction probabilities.
* The default scans each nontrivial field once. Setting `Refocus` allows
  extra local scans of some long fields, counted in `Refocused`. Long
  or fenced content can differ from the document-oriented legacy path.
* Results borrow the input and workspace until reuse. Dense result buffers
  scale with K and framing metadata scales with N. Treat `SelectionCapped`
  or incomplete scans as requiring separate review. The shortlist alone
  cannot establish that a request is safe.

### Experimental multi-vector HTTP request model

With the same build tag and workspace, `DefaultHTTPMultiModel` makes one
request decision. It leaves `AnalyzeHTTP` and the parameter models unchanged.
Load the model and configuration once, then reuse one workspace per worker.

```go
model, err := secvec.DefaultHTTPMultiModel()
if err != nil {
    return err
}
cfg, err := secvec.DefaultHTTPMultiConfig()
if err != nil {
    return err
}
var w secvec.HTTPRegionWorkspace
defer w.Close()
result, err := model.AnalyzeInto(request, cfg, &w)
if err != nil {
    return err
}
fmt.Println(result.Prediction.IsAttack, result.Prediction.HighConfidence,
    result.Incomplete, len(result.Regions.Fields))
```

* `EmbedHTTPMultiInto` exposes the same representation without classifying.
  `Global()` summarizes all admitted values in 128 dimensions, including
  protocol context, peak and average features, and cross-field evidence.
  A lightweight ranker selects K local 128-dimensional vectors. The default
  policy admits up to 1,024 values and 128 KiB of field data and keeps
  2–32 values when available, expanding at rank 0.05. Changing this policy
  can affect calibration. Rank is a selection priority.
* Ragel tracks a 64-byte punctuation window at 32-byte intervals during
  each payload scan. The request path never asks for a second local scan.
  The classifier reads 248 features, combining the global view with a
  weighted mean of the local views. Each weight is `rank² + 0.0001`.
  Pooling replaces coordinates 48–55 with window statistics and drops the
  final eight key-sketch coordinates. The returned field vectors stay intact.
* Treat `Incomplete` as a coverage warning, including framing or decoding
  gaps, omitted fields and selection saturation. Handle incomplete negatives
  separately. Read field metadata before reusing the workspace or input.
  Only the request receives a verdict.

The [request extractor](cmd/secvec-http-multi/main.go) reads JSONL with
base64 `request`, `label` (`benign` or `attack`) and `split` (`train`,
`calibration` or `validation`). Keep related sites, routes and campaigns
together when splitting. The [trainer](cmd/secvec-http-multi/fit.py) can
also fit the ranker from separately labelled field rows. Use the same
ranker for request extraction and inference.

```sh
go run -tags minirehs_regions ./cmd/secvec-http-multi < requests.jsonl > requests.bin
python3 cmd/secvec-http-multi/fit.py request requests.bin output --ablate
```

### Inspecting HTTP context and site anomalies

`model.InspectInto(request, cfg, nil, &w)` adds context checks while each
Ragel lane is live. It preserves the raw model output in `Prediction`.
`Signals` records the additional evidence. Encoded NULs and combinations
of unusual encoding with path syntax can raise `Alert`. A complete proxy
report with no competing field evidence can move to `Review`. This is a
shape check on extracted leaves, with no claim of browser authentication.
Keep a separate queue for `Review`, which also covers incomplete negatives.

For a stable service, build an optional read-only profile offline using
trusted, complete requests from that service. The example allows up to
4,096 routes and 65,536 field definitions in total. It requires 64
observations before judging a field's distribution.

```go
builder, err := secvec.NewHTTPProfileBuilder(4096, 65536, 64)
if err != nil {
    return err
}
for _, raw := range trustedRequests {
    if err := builder.ObserveTrusted(raw, cfg, &w); err != nil {
        return err
    }
}
profile, err := builder.Freeze()
if err != nil {
    return err
}
inspection, err := model.InspectInto(request, cfg, profile, &w)
if err != nil {
    return err
}
fmt.Println(inspection.Alert, inspection.Review, inspection.Signals)
```

The profile covers method and route template, query keys, form fields and
JSON leaves from all admitted fields, including those outside K. It tracks
value type, length range and punctuation. Changes can trigger review on
their own. Select profiles by trusted service identity and refresh them
offline when APIs change. Route templates can contain static path segments.
Protect profiles accordingly. The live path never learns from traffic.

For a read-only data service that intentionally publishes an entire table,
the host can declare that contract after authentication and routing.
`profile.WithPublishedReads(secvec.HTTPPublishedRead{Path: "/reports",
Parameter: "sql", Table: "Books"})` returns a new profile and an error.
A nil profile is valid. Calling the method again replaces the catalog.
Use a separate profile per authorized service. The request's Host header
does not establish service identity.

`ScreenInto` and `DetectInto` can resolve a lexical SQL alert for an exact
`SELECT * FROM Books` on that path in a single GET query parameter.
Use HTTP/1.1 origin form, percent-encoded spaces and literal case-sensitive
path, parameter and table names. Additional parameters, a request body,
other evidence or incomplete coverage prevent this resolution.
`BaseAlert` records the original alert and `HTTPResolvedReportQuery`
identifies the interpretation. The catalog never authorizes execution.
SQL outside the contract still goes through normal detection.

### Tiered HTTP decisions and cookie values

The same `minirehs_regions` build supports an optional verifier. Create the
filter once and give each worker a reusable `HTTPRegionWorkspace`. The
default configuration keeps the same request model, field budgets, ranker
and adaptive K. Existing APIs retain their original decisions.

```go
filter, err := secvec.DefaultHTTPFilter()
if err != nil {
    return err
}
cfg, err := secvec.DefaultHTTPMultiConfig()
if err != nil {
    return err
}
var w secvec.HTTPRegionWorkspace
defer w.Close()
result, err := filter.FilterInto(request, cfg, nil, &w)
if err != nil {
    return err
}
fmt.Println(result.BaseAlert, result.Alert, result.Review, result.Incomplete)
```

* `BaseAlert` preserves the result of `InspectInto` for comparison. A
  previously alerted request lacking corroboration goes to `Review`.
  Handle review separately, including incomplete negatives. Dropping the
  queue loses coverage. An optional trusted profile can replace `nil`.
* The filter uses bounds on remaining leaves to stop once tree decisions
  are fixed. It checks structural evidence within a field and scores only
  selected candidates. `RequestTrees`, `ScoredValues` and `ValueTrees` count
  this work, excluding the field ranker. Inspection never rescans a winner.
* For diagnostics, `model.InspectValuesInto(request, cfg, nil, &w)` returns
  the full request score and `Values[i]` aligned with `Regions.Fields[i]`.
  Both slices expire on workspace reuse. The separate 160-coordinate
  value schema includes 88 payload coordinates, eight carrier indicators,
  32 structure features and 32 differences between the raw and normalized
  scanner tracks. Ordinary cookie names are excluded. `DimValueMixed`
  flags a joint key/value scan. A truncated track supplies no decode deltas.
  Fast scalar paths supply only selected purity indicators.
* To fit a verifier, use the field-labelled JSONL format above. Partition
  sites, routes, decoded values and related examples before extraction.
  Repeated keys require a zero-based `occurrence` in wire order. Use
  `DecodeHTTPValueModel` and `NewHTTPFilter` to load a custom verifier.

```sh
go run -tags minirehs_regions ./cmd/secvec-http-value < fields.jsonl > values.bin
python3 cmd/secvec-http-value/fit.py values.bin output --ablate
```

### Screening HTTP traffic

Use `ScreenInto` to distinguish direct alerts, unresolved requests and
contextual passes. It shares the two forests with `FilterInto`. Existing
callers keep their previous coverage budgets and decisions.

```go
cfg, err := secvec.DefaultHTTPScreenConfig()
if err != nil {
    return err
}
result, err := filter.ScreenInto(request, cfg, nil, &w)
if err != nil {
    return err
}
switch {
case result.PolicyViolation != 0:
    // Apply the service's schema policy. The request can also have attack evidence.
case result.Alert:
    // Handle an attack alert.
case result.Review:
    // Inspect further, including incomplete negatives.
case result.Resolution != 0:
    // Contextual pass. Count or sample by reason for drift monitoring.
}
```

* Each worker owns one workspace. The preset admits up to 8192 fields and
  128 KiB of payload per request. It retains the same adaptive 2–32 fields.
  The screen handles up to 128 nested JSON containers. Deeper inputs
  report both `HTTPJSONDepthLimit` and `HTTPJSONFraming`. The stack
  grows only for documents exceeding 32 levels.
  The per-field decoder can grow to 128 KiB. Raw protocol framing, decoded
  tracks and bounded token inspection are separate from the single payload
  submission per field. Selected values are never submitted again.
* `cfg.MaxDecodeBytes` bounds each transfer, content, charset and individual
  field decoder in `ScreenInto` and `DetectInto`. The default is 128 KiB.
  Set `cfg.Limits.MaxBytes` independently to bound total admitted field bytes.
  Bound the raw request at the HTTP server as well.
* For a worker handling uploads, one option is to set both limits to
  `512 << 10` and call `w.SetStandardByteLimit(128 << 10)`. This reserves
  space above 128 KiB for a plain unstructured body or multipart upload
  that fits together with the existing fields. It never increases either
  configured limit or the budgets for compressed data, transfer decoding,
  RPC, media, or decoding individual MIME parts. Zero restores uniform
  budgets. Measure tail latency with representative large requests before
  enabling the reserve. The benchmark accepts `-standard-bytes`.
* Supply one complete request. The detector checks chunk endings, trailers,
  gzip members, deflate streams and length conflicts. If a trusted upstream
  has already decoded Content-Encoding, set `cfg.ContentDecoded = true`
  only for those requests. Any Content-Length and transfer framing must
  describe the supplied bytes. Never derive this setting from a client header.
* `result.Regions.CoverageIssues()` returns a bit mask. For example,
  `HTTPBodyDecodeLimit` means a partial body decode and `HTTPSelectionLimit`
  means a qualifying field exceeded the retention limit. Multiple causes
  can occur together. Incomplete requests stay in review unless evidence
  warrants an alert. `FilterInto` retains its legacy decoding behavior.
* `ScreenInto` and `DetectInto` record the first independently confirmed
  behavior in `result.Evidence`. When `Kind` is nonzero, `Location` and
  `Track` identify where the evidence appeared. `Index` is the input field
  number and can be matched against `HTTPRegion.Index`. A field outside
  top-K can still trigger an alert. The record contains no request bytes.
  A zero kind leaves the model and context checks responsible for the decision.
* `HTTPBehaviorSystemPath` records a sensitive file reference with paired
  anomalous separators or repeated traversal in one field. The independent
  `HTTPExposureProbe` signal identifies GET or HEAD requests for private
  files, backups or source-control metadata at the end of the request path.
  Account for intentional file hosting when choosing an enforcement policy.
  Neither signal establishes that the server returned the file.
* Screening includes unkeyed Cookie fragments. A request target containing
  unescaped spaces is inspected through the final HTTP version delimiter
  and marked incomplete. Keep the upstream HTTP parser responsible for
  rejecting malformed framing.
* Multipart boundaries keep their original case and must match a line.
  File names, extended file names and part contents are separate inputs.
  Oversized files leave room for following fields and require review
  unless the request already alerts. Recognized PNG, JPEG, GIF and WebP
  envelopes use a dedicated embedded-script scan. It sees every admitted
  media byte and shares a `MaxDecodeBytes` budget across the request.
  `HTTPMediaLimit` indicates partial media inspection. `MediaBytes` is
  included in `ProtocolBytes`. The scan does not decode image pixels,
  unpack archives or certify that a file is safe to store or execute.
* A complete browser proxy report, a metadata link, an inert link, a
  numeric preference array or a page title can explain an unconfirmed
  model signal. Coverage gaps prevent a contextual pass. Weak matches
  across many fields may still require review. Monitor both the alert and
  review queues on local traffic before enforcing any action.
* The default profile remains advisory. For a single service with a stable,
  exhaustive contract, call `closed, err := profile.ClosedService()` after
  freezing the profile, check the error and pass `closed` in place of
  `nil`. A completed request violating the learned route, field count,
  field name, type, length or punctuation constraints raises a policy
  alert. A policy violation alone does not establish malicious intent.
  Check the profile against separate trusted traffic after every API
  change. Route templates and field summaries cannot express arbitrary
  business rules or authorization decisions.
  Use `profile.AuditClosedService()` for an independent policy signal.
  It returns a copy that records `PolicyViolation` without turning a
  contract violation into an attack alert.

### Resolving HTTP reviews inline

With `minirehs_regions`, initialize the detector and screening configuration
once per service. Call `DetectInto` directly on each complete request. It runs
the screen internally and reuses the retained fields for eligible reviews.
Calling `ScreenInto` first would scan the payload twice.

```go
detector, err := secvec.DefaultHTTPDetector()
if err != nil {
    return err
}
cfg, err := secvec.DefaultHTTPScreenConfig()
if err != nil {
    return err
}

// Each worker consumes a channel of complete requests and owns its workspace.
var w secvec.HTTPRegionWorkspace
defer w.Close()
for request := range requests {
    result, err := detector.DetectInto(request, cfg, nil, &w)
    if err != nil {
        return err // No valid decision.
    }
    switch {
    case result.Alert:
        // With a closed profile, check PolicyViolation separately.
    case result.Incomplete:
        // Preserve incomplete coverage even when review is also set.
    case result.Review:
        // Route unresolved requests to further inspection.
    default:
        // Pass.
    }
}
```

First-stage alerts and passes are final. Automatic release requires complete
coverage and agreement on every candidate. Promotion requires corroborating
evidence in the same field. Monitor `Outcome` to separate protected requests,
model abstentions, releases and promotions. `ReviewFields` and `ReviewTrees`
measure the extra work. `Regions` borrows the request and worker storage until
reuse or close. Validate both queues on representative traffic before enforcement.

For unresolved requests, `result.ReviewReasons()` returns a bit set.
For example, coverage loss and a budget limit can describe the same
request. Count that request once when estimating operator load. Check
`Incomplete` on alerts as well. A missing or unsupported coding is
reported separately from corrupt data in a supported stream.

Call `w.SetContentMode(secvec.ContentCompact)` once per worker to retain
profiles for selected fields. Use `w.RegionContent(i)` with indices from
`result.Regions.Fields` before reusing the worker. The returned profile
contains no input slices. `Scalar` means only a shape was available and
`Mixed` means that a name and value shared a lane. Collecting profiles
disables the User-Agent cache. `ContentOff` releases the profile buffers.

`Attribution` records the source of an alert and the causal field when
available. For offline selection audits, call
`detector.DetectTraceInto(request, cfg, profile, &w, trace)` in place of
`DetectInto`. It returns the decision, an updated slice of `HTTPFieldTrace`
and an error. Each trace entry has an input index, field component,
occurrence and rank. Rank zero means the field was dropped by selection.
`FormPlus` marks an explicit `+` to space conversion in a query or form.
For paths and cookies the raw track retains the literal character.
`InferredPlus` marks cases where the decoded track also considered form
semantics. JSON strings keep literal plus signs even alongside percent
escapes. `NormalizedBytes` reports the length of the decoded track, if any.
Omissions before ranking are counted separately. Pass the entire returned
slice to the next call for reuse. Names can contain sensitive information
and borrow storage until worker reuse or close.

To compare value selection without changing a detector, configure
`w.SetSelectionProbe(&secvec.HTTPSelectionProbe{Selection: cfg.Selection,
Order: secvec.HTTPSelectionWindow, Visit: collect})`. The callback receives
a `secvec.HTTPSelectionSample` with its own pooled vector and value slots
from the same scan. It can use a different bounded K (maximum 256).
Copy any fields needed beyond the callback. Supplemental identifiers
stay outside both value pools. Pass `nil` to disable the probe. Use the
primary result for classification, attribution and coverage.

`w.SetStructureOptions` enables a separate syntax observer. With
`HTTPStructureAll`, set `Track.InnerLanguages` to `ragel.SyntaxAll` and
`Track.XMLAttributes` to true for quoted XML attributes. The observer
uses the declared XML media type. `StructureProjection.LeafBody` and
`Inner.RawXMLAttributes` refer to the raw field. Map a nonempty range
to the supplied request using `HTTPSourceMap.WireRangesInto`. The two
optional 32-coordinate projections `SQLFlow()` and `SQLComparisons()`
describe source relationships and operand pairs independently of the
embedded models. Check syntax limits separately from detector coverage.

Set `Track.HTMLAttributes` to link valued HTML attributes to opening
tags and embedded calls. The equivalent payload option is
`ragel.SyntaxOptions{Languages: ragel.SyntaxAll, HTMLAttributes: true}`.
`StructureProjection.HTMLAttributes` keeps up to two spans on `FieldView()`.
`Omitted` counts committed attributes lost at either retention limit.
`Unfinished` counts values begun in abandoned or unfinished tags.
Check the raw ranges before mapping to the wire. A recovered tag, a
handler name or a child call alone cannot establish execution or intent.
Offline, use `-structure all -html-attributes` in `secvec-replay` or
`-html-attributes` in `secvec-syntax` for the larger per-track sample.

With `Track.Sequence`, `StructureProjection.Sequence` exposes 96 optional
coordinates in `SequenceFeatureNames()` order. The raw and primary blocks
measure token and role distributions, conditional entropy and local
relationships. The last block compares the field and normalization views
to raw. A missing view is marked separately. These features have no effect
on the embedded models. For offline training, `secvec-structure -sequence`
appends the winner and peak vectors for Payload or the first, peak and
rank-weighted local vectors for HTTP. The stream version is `0003` or
`0004` when `-inner-languages` is also enabled. Existing rows remain the
prefix of each extended row.

Keep `HTTPFramingOptions` at zero unless the upstream representation
is known. `WireMessage` requests a single length-framed HTTP/1 message.
`UnfoldHeaders` permits restricted folding of ordinary headers.
`JSONContainers`, `Base64JSON`, `JSONSingleQuotes` and `JSONBareKeys`
describe distinct endpoint contracts for JSON media types. Each extension
remains observable as a protocol anomaly. None authorizes trusting an
upstream content decoder.

The screen separates an exact `select` query or form key from a nonempty
projection value. Both are inspected. Compound and escaped keys keep
their joint view. `HTTPReportedResource` marks a narrowly framed browser
report with an independently accounted-for blocked destination. All
reported values are untrusted, even if the engine resolved the review.

To train a custom detector, partition related requests upstream. Each JSONL
object carries a base64 `request`, a `label` (`benign` or `attack`) and a
`split` (`train`, `calibration` or `validation`). The trainer groups candidates
by request and excludes ambiguous multi-field positives from fitting. Load
`output/review.svhf` with `NewHTTPDetector` and the matching first-stage filter.

```sh
go run -tags minirehs_regions ./cmd/secvec-http-review < labelled.jsonl > review.bin
python3 cmd/secvec-http-review/fit.py review.bin output --ablate
```

### Evaluating a shadow policy

The experimental `ShadowInto` API requires `minirehs_regions`. Call it once
per request using the same detector, config and per-worker workspace as
`DetectInto`. The first return value keeps the detector's original decision
and borrowed lifetime. The second is a copy without field names or values.
The library never enforces an action or returns `BLOCK`.

```go
opts := secvec.HTTPShadowOptions{} // unknown capture quality
if completeMessage { // established by the adapter
    opts.Input = secvec.HTTPInputComplete
} else if knownTruncated {
    opts.Input = secvec.HTTPInputPartial
}
detected, advice, err := detector.ShadowInto(request, cfg, nil, &w, opts)
if err != nil {
    recordFailure(advice.Status)
    return err
}
recordOutcome(detected.Alert, detected.Review, advice.Action, advice.Status, advice.Reasons)
```

`ALLOW` means a complete detector pass within the declared contract.
`OBSERVE` keeps alerts lacking corroboration and context uncertainty visible.
`REVIEW` includes unresolved reviews and incomplete inspections, even when
`Alert` is also true. `WOULD_BLOCK` requires an alert, both high forest
decisions, a supported relation on the attributed field and a retained,
complete, unambiguous scalar. The forests share features. Agreement does
not establish statistical independence. Inspect `Issues`, `Status` and
`Reasons` separately. A missing reason can mean a check was never reached.
Use `Scores: true` for offline audits of the request forest and eligible
attributed values. Check `Scored` and `ValueTested` before using the scores.
These estimates require calibration on the intended population.

| Adapter supplies | Inspection contract |
| --- | --- |
| Independently delimited record | One HTTP/1.0 or 1.1 envelope. The default accepts a separately delimited body. A declaration of complete capture comes from the trusted adapter. |
| HTTP/1 wire message | Set `WireMessage`. Delimit one message upstream and preserve ordered duplicate headers. Provide the complete transfer framing, including chunks when present. Connection parsing and request routing belong to the adapter. |
| HTTP/2 or HTTP/3 | Decode frames and header compression upstream. Convert each stream to one unambiguous HTTP/1.x envelope with consistent authority, target, lengths and duplicate field semantics. Mark any lossy or uncertain conversion as partial or unknown. |
| Already inflated content | Set `ContentDecoded` only when the trusted upstream removed the content coding. Lengths and transfer framing still describe the bytes supplied. Unsupported encodings and exhausted budgets remain observable gaps. |
| Partial capture or missing bytes | Supply `HTTPInputPartial` when known. Leave the input state unknown otherwise. An empty record is an error. Neither state qualifies for automatic disposition. |

Bound wire bytes and queue time upstream. The synchronous call has no
mid-request cancellation. Keep the input and worker exclusively owned until
it returns, even when a caller times out. Account separately for timeouts,
queue drops, configuration failures and consumed budgets. Never turn those
observations into detector passes. `Close` the workspace at worker shutdown.

### Bounded shadow workers

With `-tags minirehs_regions`, use one `HTTPWorker` per lane and trust domain
when the adapter needs admission control, version changes or results that
outlive scratch reuse. The zero worker is ready. Build a plan once from a
verified deployment manifest.

```go
cfg, err := secvec.DefaultHTTPScreenConfig()
if err != nil { return err }
detector, err := secvec.DefaultHTTPDetector()
if err != nil { return err }
plan, err := secvec.NewHTTPPlan(secvec.HTTPWorkerConfig{
    Version: 1, Detector: detector, Multi: cfg,
    Representation: secvec.HTTPWire1,
    MaxRequestBytes: 4 << 20, RecycleBytes: 512 << 10,
})
if err != nil { return err }
var worker secvec.HTTPWorker
defer worker.Close()
// Repeat inside the lane. Input state comes from the trusted adapter.
obs, err := worker.Inspect(ctx, plan, request, secvec.HTTPShadowOptions{Input: captureState})
recordObservation(obs, err)
if err != nil { return err }
```

The example limits admission to 4 MiB and drops scratch after a request or
decoded total above 512 KiB. These are independent of the default 128 KiB
payload and per-stage decode limits. `RecycleFields` adds a field-count
high-water mark. Wire mode forces wire checks. Use `HTTPRecord1`,
`HTTPConverted2` or `HTTPConverted3` only for trusted records as described
above. The plan does no conversion. Keep its detector, profile and ranker
immutable. Publish a replacement with `atomic.Pointer[secvec.HTTPPlan]`,
load once per request and keep the previous pointer for rollback. Switching
plans clears that lane's scratch and optional header cache before reuse.

The worker refuses concurrent use immediately. Busy, closed, oversize and
pre-canceled calls have `Ran == false`. Expiration detected after a scan
preserves findings and returns an error with incomplete `REVIEW` advice.
`Advice.Status` includes capture and selection gaps beyond `Stats`. Bound
queues upstream. Drain active calls before closing a worker.

### Private aggregate telemetry and offline load tests

`github.com/yaklang/secvec/telemetry` records counters only. Use `NewScope`
with a secret random 32-byte key and configured service and route group
names. Never derive those names from request data. `New` takes SHA-256
digests for the engine, model bundle and effective settings plus the scope,
worker ID and a nonzero interval shared by workers. `EmbeddedHTTPModelHashes`
returns the four individual default asset digests in bundle order. The
load tool hashes their concatenated binary digests. Authenticate model
files separately and use a distinct manifest for external assets.

Use a separate `*telemetry.Window` per lane, scope, version and interval.
Call `RecordObservation` with input length, coarse media enum, elapsed
time, observation and error, including rejected calls. `Record` accepts
the borrowed `ShadowInto` result and a pointer to its advice. Pass nil for
missing advice. A false return counts an instrumentation error once.
Rotate at a request boundary and encode the finished pointer with
`json.Encoder` to a private file. The collector retains at most 128
intervention groups. Groups under five observations and overflow have
separate totals. This suppression offers no formal privacy guarantee.
Protect the reports and keep keys separate.

```sh
go build -tags minirehs_regions -o "$private/soak" ./cmd/secvec-http-soak
"$private/soak" -workers 4 -passes 12 -gc-every 4 \
  -reload-every 4 -review assets/http_review.svhf -windows "$private/windows.jsonl" \
  < "$private/requests.bin" > "$private/passes.jsonl"
python3 tools/secvec-bench/telemetry.py "$private/windows.jsonl" --out "$private/summary.json"
```

Use a private directory and the framed benchmark format. The tool reads
stdin without opening sockets. Capture defaults to unknown, so certified
throughput is zero unless the input contract justifies `-capture complete`.
The default requires wire framing. `-wire=false` selects delimited records.
Every admitted result is checked against an uncached serial shadow scan.
Reload verifies the exact embedded review asset, then alternates equivalent
plans. The input digest includes framing and labels. Wall throughput includes
work distribution, optional counters and comparison. Latency measures
`Inspect` alone. Input loading, serial checks during setup, sorting, export
and explicit collections are outside timed passes. RSS is a process high
water mark including the resident dataset and oracle. Compare
`post_gc_heap_bytes` across collections to study retention.

Use `--previous` with a separate earlier window file to measure changes
in rates and histogram distributions. Each file covers one scope and
version with unique worker/interval pairs. Keep worker and interval
coverage consistent across collections. The reports contain no labels or
request identities. Rate changes alone cannot establish false positives,
per-request regressions or a causal model effect. Use authorized reviewed
cases for those comparisons. There is no automatic update or enforcement.

### Learning from private HTTP feedback

With `-tags minirehs_regions`, create one `HTTPEdge` per trusted virtual
service. Supply the service ID from the host configuration and a random,
persistent 32-byte key from local secret storage. Keep a separate
`HTTPRegionWorkspace` per worker. Use `DefaultHTTPScreenConfig` and the
same byte budgets for training and serving.

```go
cfg, err := secvec.DefaultHTTPScreenConfig()
if err != nil { return err }
edge, err := secvec.NewHTTPEdge(serviceID, key, cfg)
if err != nil { return err }
learner, err := edge.NewLearner(secvec.EdgeLimits{})
if err != nil { return err }

var w secvec.HTTPRegionWorkspace
defer w.Close()
if err := w.SetEdgeSampleLimit(4); err != nil { return err }

// On a sampled request, call CaptureInto in place of DetectInto.
result, sample, err := edge.CaptureInto(request, nil, &w)
if err != nil { return err }
handle(result.Base.Alert, result.Review(), result.Base.Incomplete)
if !sample.Incomplete() && sample.Fields() > 0 {
    _, err = learner.Observe(sample)
    if err != nil { return err }
}
```

`edge.DetectInto(request, profile, &w)` performs ordinary serving. Check
errors, alerts, coverage and review independently. `Base` always exposes
the detector's original decision. Only a complete, single-cue pending
review with independent permission to pass can be resolved. Alerts,
credentials, navigation and protected or missing evidence retain their
original treatment. `ShadowResolved` never affects serving.

The sampled path adds content measurements while a field's scanner is
live. The optional sample limit covers up to 256 early field ordinals
without changing ranking, K or prediction. `sample.Position(i)` indexes
`Base.Regions.Fields` followed by `Sampled`. Both lists borrow input.
Only the detached `sample` may outlive worker reuse. Its measurements
and keyed identifiers are still private. For asynchronous collection,
use a bounded queue and count dropped observations separately.

Use a single owner for each learner. `Observe` and `Distribution` track
field statistics, drift, new encoding patterns and peer locations.
They never authorize decisions. `Feedback(sample, EdgeFeedback{...})`
accepts a verified `EdgeBenign` or `EdgeAttack` verdict, a producer
`Source` and a `Group` shared by every derivative of an original record.
Assign both IDs out of band. Never use incoming traffic to assert trust.
Defaults allow 2,048 entries per field table, 65,536 feedback records
and 32,768 per source. Start a new window before reaching capacity.

Train in the background with `learner.Train(secvec.EdgeIncremental,
version, expires)`. `EdgeProfile` provides a range-based comparison.
Each rule needs at least three distinct measurements from each of two
independent producers. Their contributions are balanced. An empty
candidate is a valid cold start. A verified attack on a candidate field
revokes in-memory releases from that learner even on duplicate feedback.

1. Feed an independently held-out, representative stream to
   `candidate.NewValidation()` using `Validate(sample, feedback)`.
   Include attack controls. Overlap, malformed inputs or a new miss
   invalidate the run. `Approve()` requires a measured reduction for
   every rule. These minimum checks cannot establish representativeness.
2. Call `edge.Stage(approval)`, compare shadow and original results,
   then explicitly call `edge.Promote(version)`. `Status()` exposes
   active and shadow versions and counters. `Rollback(version)` cancels
   a shadow or reverts one serving release. Expiry restores base decisions.
3. Serialize operator changes. `Save(path)` writes an authenticated,
   encrypted checkpoint with private permissions. Keep its returned
   high-water mark in independent, trusted monotone storage. Rollback
   also consumes a version. Persist it before a restart. Use
   `Load(path, minimum)` on a fresh edge with the same configuration
   and secret. A restored image has no connection to earlier learners.
   It contains only serving rules, one predecessor and version metadata.
   An old file alone cannot prove freshness. Rotate keys before 2³² seals.

Checkpoints are bound to the exact content weights. To keep serving a
checkpoint from the first classifier, construct the edge with
`NewHTTPEdgeWithContent(serviceID, key, cfg, secvec.ContentV1)`.
Moving to `ContentV2` requires new observations, validation and shadow
deployment. A failed restore never enables an older model automatically.

`cmd/secvec-edge-bench` measures learning prefixes with framed inputs and
digest-checked sidecars. `-train` selects the control window with a
feedback sidecar. For repeated names, `-occurrences` joins aliases by
route, value role, container, name and zero-based occurrence using
`edge.CaptureTraceInto`. Whole documents are counted separately as
`Entities`. Only `Annotated` scalar targets contribute to `Retained`.
`FocusUsable` includes an auxiliary sample when enabled.

Its `-timing` mode rotates cases on the same
offline requests. The synthetic lifecycle fixture is independent of the
timed traffic. `sampled` sends about 1% to a bounded observation queue,
`sample` captures every request, and `shared` and `dedicated` continuously
train on detached controls with zero or one extra Go execution slot.
CPU and allocation figures include background work.

### Measuring single-worker HTTP throughput

```sh
go test -tags minirehs_regions -run '^$' -bench '^BenchmarkHTTPInline$' -cpu 1 -benchmem .
go run -tags minirehs_regions ./cmd/secvec-http-bench -runs 3 < labelled.jsonl
```

The offline benchmark accepts one base64 `request` per JSON object, with
an optional `label` of `benign` or `attack`. For large local replays,
`-format framed` reads a big-endian uint32 record ID, one label byte
(0 benign, 1 attack), a big-endian uint32 request size and the raw HTTP
bytes. The default `-max-request-bytes` is 16 MiB and `-max-bytes`
allows 256 MiB of requests per dataset. It never sends requests.

Each output line measures one in-memory pass through a warmed detector
with one worker and `GOMAXPROCS=1`. The elapsed time excludes loading,
warmup and sorting. Input MB/s and Mbit/s count raw HTTP bytes including
headers. Complete-input Mbit/s counts only requests without an
`Incomplete` flag over the same elapsed time. Protocol and field byte
counts can overlap. Do not sum them. Compare like-for-like traffic and
check omitted fields, verdicts per label, Go heap allocations and the
P50 to P99.9 call latencies in nanoseconds. These rates exclude network
and TLS work.

Compare coverage and cost by setting `-max-fields`, `-max-payload-bytes`,
`-max-decode-bytes`, `-min-k` and `-max-k`. Only use `-content-decoded` for
trusted, already decoded captures. Each line includes the settings and
counts requests by `incomplete_reasons`. Those counts can overlap.
`review_reasons` follows the same rule for final reviews. Measure
projection cost with `-content-mode compact` or `-content-mode detailed`.
Add `-content-scores` to classify every retained non-scalar region during
the timed call. `scored_profiles` counts those evaluations.
`payload_Mbit_per_second` measures the admitted field bytes and
`complete_requests_per_second` excludes incomplete requests from the
count while retaining their processing time.
`complete_payload_Mbit_per_second` excludes payloads from incomplete
requests. The tool also groups latency by size, field count and K.
Process CPU time and peak RSS are reported on Linux and macOS. The
worker estimate measures retained Go heap after collection and excludes
native allocations. Use `-rows NEW_FILE` for private per-input timings.

Services with recurring browser traffic can opt into one of two
worker-local caches. `w.SetUserAgentCache(256)` considers the first
eligible User-Agent value of 24–512 bytes. `w.SetHeaderCache(256)`
considers User-Agent, selected negotiation, caching, client hint and
fetch metadata values of 8–512 bytes. Both modes skip credentials,
cookies, referrers and custom headers. Each call replaces the previous
cache. Zero entries clears it (the default), and the limit is 4096.

Keep each worker within a single trust domain. It retains salted SHA-256
digests and feature projections of neutral values without header text.
Treat both as sensitive. Reuse may be observable through timing.
Leave it off where those trade-offs are unacceptable.

Every header goes through HTTP parsing and consumes its usual field
and byte budgets. A hit reuses only the payload prefix and syntax
window at the original batch position. Ranking, peer features and the
decision are recomputed. Misses pay for a digest and a normal scan.
Content observations and refocusing disable reuse.

Compare the default with `-user-agent-cache 256` and `-header-cache 256`
in separate runs. `header_cache_lookups`, `header_cache_hits` and
`header_reused_bytes` include the User-Agent subset reported separately
under `user_agent_*`. Each timed pass starts with an empty cache.

### Worker scaling and fixed arrivals

Build `cmd/secvec-scale-bench` for a separate multi-worker replay. It reads
the same private binary frames as `secvec-replay`. Each worker owns its
scratch and shares the read-only models. The command sets `GOMAXPROCS` to
the worker count. An ordered serial pass computes the reference digest.
Warm-up and timed passes check each observation against its own reference.
Input limits reject an oversized corpus as a whole.

| Mode | Path | Additional inputs |
| --- | --- | --- |
| `payload` | Reusable `PayloadWorker` | |
| `payload-pooled` | Default `DetectPayload` | |
| `semantic` | Payload with experimental ranking | `-semantic-model` |
| `http` | `DetectResultInto` | |
| `shadow` | `HTTPWorker.Inspect` | |
| `http-semantic` | HTTP with experimental ranking | `-semantic-model` and its matching `-joint-model` |

Use a fresh private output directory for each configuration. This example
uses complete HTTP records. Only set `-capture-complete` when the capture
guarantees it. Use `-wire` for framed HTTP/1 wire messages. HTTP modes
require the `minirehs_regions` build tag.

```sh
go build -tags minirehs_regions -o "$work/scale" ./cmd/secvec-scale-bench
series=$(mktemp -d "$work/http.XXXXXXXX")
for workers in 1 2 4 8 12 16 20; do
    for rate in 0 20000; do
        "$work/scale" -mode http -capture-complete -workers "$workers" \
            -runs 3 -shuffle 2601 -batch 1 -rate "$rate" \
            < "$frames" > "$series/$workers-$rate.jsonl" || exit 1
    done
done
python3 tools/secvec-bench/scale.py --out "$series/summary.json" "$series"/*.jsonl
```

With `-rate 0` workers run at saturation. A positive rate schedules a
fixed number of arrivals per second across all workers. Each arrival is
timed from its intended start, including scheduler delay and any backlog.
The benchmark drains the entire queue. `service` covers detector time,
`queue` covers time to first execution and `end_to_end` includes both.
The peak counts arrivals still waiting to start. Compare first and last
quarter delays and the drain time to identify persistent overload. Sweep
rates around each measured capacity. Keep `-batch 1` for comparable
saturation and scheduled measurements.

The summary checks input, build, model and serial result digests and
compares only matching settings. It reports medians and ranges across
passes, including each pass's latency percentiles. Parallel efficiency
uses complete input throughput relative to one worker at saturation.
Complete byte rates count only fully covered records and charge the
entire elapsed time. Payload bytes count work on payloads inside those
records. Incomplete results can also have alerts or reviews. Check
`incomplete_only` for the remainder. Group timing by byte size, field
count, media type or semantic reading to distinguish workload changes.
Go allocation rate and estimated retained heap per worker exclude C
allocations. Process peak RSS includes setup and the reference pass.

To evaluate more capacity for plain bodies and uploads, set a higher
`-stage-bytes` and retain a lower `-standard-bytes`. Adding
`-record-reserve` lets eligible JSON and form values share the reserve
while preserving the per-field limit. Compare coverage and decisions on
the same input before adopting a different budget.

For HTTP workloads, `-wire` and `-wire-framing` both require HTTP/1 wire
framing. Use `-unfold-headers`, `-json-containers`, `-base64-json`,
`-json-single-quotes` or `-json-bare-keys` only for workloads with the
corresponding upstream contract. These options apply to the detector,
the shadow worker and the joint ranker. The report records the contract
in `settings.framing` when any extension is active. A fully scanned
request can still have a protocol anomaly. `-capture-complete` describes
the input capture independently of these parser settings.

### Replaying the offline benchmarks

The [benchmark catalog](tools/secvec-bench/benchmarks.json) maps B01–B12
to inputs, metrics and command options. Python 3.11+ runs the core tools.
The optional Coraza reference has a separate Go module. Keep datasets,
profiles, output rows and diffs in a private directory outside the checkout.
The example below runs the shipped development payload split. The original
split name is retained for traceability.

```sh
umask 077
work=$(mktemp -d)
bench=tools/secvec-bench
python3 "$bench/wild.py" examples/datasets/wild_github_benchmark.jsonl "$work/wild"
go build -tags minirehs_regions -o "$work/replay" ./cmd/secvec-replay
"$work/replay" -mode payload -input-sha256 < "$work/wild/requests.bin" > "$work/run.jsonl"
python3 "$bench/score.py" B01 --mode payload --dataset wild-dev \
    --framed "$work/wild/requests.bin" --labels "$work/wild/labels.jsonl" \
    --positive-label attack --rows "$work/run.jsonl" --revision "$(git rev-parse HEAD)" \
    --out "$work/result.json"
```

For HTTP inputs, use `-mode http`. Enable `-field-names -all-fields` only
for authorized selection audits. `-profile FILE -closed` uses the independent
policy signal. Keep mixed anomaly datasets separate from attack labels.
Report reviews, incomplete inspections and policy violations separately.
Pair two revisions with `--previous`, `--previous-revision` and `--diff`
on the same ordered frames. Use `performance.py` for B11. Blind scoring
requires the frozen revision, settings and corpus manifest.

For a paired enforcement audit use two replay executables on identical
ordered frames. Use `-shadow complete` only with a confirmed capture
contract. Use `unknown` or `partial` for the other input states. The
candidate records exact scores in `secvec.shadow.v1`. Keep both configs,
digests and pairs private. The configuration files record the actual
model, flags, limits and input assumptions for the two runs.

```sh
umask 077
"$baseline" -mode http -input-sha256 < "$frames" > "$work/old.jsonl"
"$work/replay" -mode http -input-sha256 -shadow complete < "$frames" > "$work/new.jsonl"
python3 "$bench/enforcement.py" B07 --dataset wcp-dev --framed "$frames" \
    --positive-label attack --previous "$work/old.jsonl" --rows "$work/new.jsonl" \
    --previous-revision "$baseline_sha" --revision "$(git rev-parse HEAD)" \
    --previous-config "$work/old-config.json" --config "$work/new-config.json" \
    --pairs "$work/private-pairs.jsonl" --out "$work/assessment.json"
```

`enforcement.py` checks ordered identities and requires explicit label
semantics. Supply `--labels` to retain independent reviews. A previous
shadow replay also yields action transitions. The report separates
detector alerts, hypothetical blocks, automatic coverage, abstentions,
unscored labels, byte coverage and request-score calibration. One-sided
binomial bounds assume independent trials. Repeated templates, tuning
panels and unreviewed traffic cannot certify a production false-block rate.
Measure the early-exit path with `secvec-http-bench -shadow` on complete
offline frames. It reports action counts alongside detector results.

`score_ranking` in the payload and shadow reports measures the individual
scores on reviewed binary labels. It groups tied scores, reports missing
values separately and retains available scores on incomplete or reviewed
inputs. The HTTP request forest precedes field confirmation and final
decisions. The sweep measures discrimination on that panel. Fit thresholds
separately before testing a fixed operating point. The empirical false
positive resolution and the one-sided zero-event bound help assess sample
size. Score values alone carry no guarantee of probability calibration.

For HTTP replay, `-selection-probe wire` mirrors the value selector.
`length` and `window` change only which tied candidates enter this second
pool. `-probe-k 4` gives it a fixed cap. The optional `selection_probe`
object reports field indices and the request forest result before any
confirmation or review. Only the main verdict counts toward detection.
Use `-structure all -inner-languages all -structure-evidence -xml-attributes`
to record XML attribute positions. A localized child of a retained
field does not count as an independently selected field.

Use `adjudicate.py sample` for stratified, private review of development
data. Give independent reviewers only the packet. It contains original
bytes in base64, omits predictions and labels, and must stay inside the
authorized environment. `adjudicate.py merge` combines two complete
ballots into a new `--labels` sidecar for `score.py`. Disagreements remain
ambiguous. Preserve the original scores and report the reviewed subset
separately. The command's `--help` describes ballot fields and evidence.

For a shadow deployment, reproduce each symptom with an authorized, scrubbed
or synthetic development fixture. Keep the original label and independent
review separate from the engine's observation. For example, pass
`metadata={"observed": {"decision": "review", "incomplete": True, "issues": 4}}`
to `corpus.Writer.add` when the observed request was sent to review with a
body length mismatch. Use an independent private corpus per input mode and
configuration. Keep credentials, personal data and raw production traffic
out of fixtures. Run only trusted local binaries.

```sh
python3 "$bench/feedback.py" pin --corpus "$work/cases" --baseline "$work/release" \
    --out "$work/lock.json"
python3 "$bench/feedback.py" check --corpus "$work/cases" --baseline "$work/release" \
    --candidate "$work/replay" --lock "$work/lock.json" --out "$work/changes.json"
```

Use `pin --settings FILE` for nondefault limits, for example
`{"dim":64}` for Payload. The pin must reproduce every observation.
Checking replays the release first and verifies the complete trace. Inspect
the private JSON diff even when the exit status is zero. A nonzero status
indicates a failed replay, changed inputs or flagged transitions such as
lost attack alerts, new benign reviews and reduced coverage. Regression
fixtures cannot estimate the frequency of these events in traffic.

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
