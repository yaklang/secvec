// Package secvec provides high-speed, human-explainable Matryoshka security
// vectorization (PVec 64d ⊂ PVec2x 128d ⊂ PVec4x 256d), CWE / MITRE ATT&CK
// risk scoring, syntax-aware long-document segmentation, WAF + NDR telemetry
// enrichment / attacker attribution, and supervised & unsupervised learning.
//
// Positioning & applicability (v0.2.3):
//   - Designed as a **non-blocking** explainable vectorization, continuous risk-
//     scoring, alert triage / prioritization, similarity search, unsupervised
//     clustering (ClusterAndTag), and sideband Edge WAF anti-DDoS IP quarantine
//     engine (EdgeGuard), rather than a standalone single-threshold inline
//     hard-blocking WAF/IPS. Downstream policy engines should combine confidence,
//     OOD flags, per-parameter ParamHits, Top-N Findings, HighDensityBomb flags,
//     and wire telemetry with exact rule/syntax verification before enforcement.
//
// Build & runtime notes (v2+):
//   - Requires CGO_ENABLED=1: backed by github.com/yaklang/minirehs (Teddy SIMD
//     SSSE3/NEON literal prefilter + C99 Glushkov bit-parallel MVS + PCRE2) and
//     its Go-native Ragel-style operator chain compiler (minirehs/ragel).
//   - Unified 3-tier Matryoshka spaces with strict bit-level prefix identity:
//     1. PVec   ( 64d): [0..63]  L7 Core Payload Layer (40 white-box + 8 Paley/Walsh-Hadamard syntax transitions + 16 N-gram sketch).
//     2. PVec2x (128d): [0..127] PVec + [64..87] Extended Sub-Primitives & Code/JS/Article Suppressors + [88..127] HTTP WAF Interaction.
//     3. PVec4x (256d): [0..255] PVec2x + [128..191] L4/TLS/Session/High-Freq NDR Attacker Attribution + [192..255] 64d Wide Sketch.
//   - Single-pass L1d streaming + Top-N saturation (AnalyzeDocumentTopN): pairs
//     an existence-only bit-parallel gateDB with syntax-aware segmentation to
//     process clean and adversarial 64KB payloads at 740-1180+ Mbps (2 vCPUs),
//     self-detecting HighDensityBomb floods on first sight while performing
//     bounded multi-window (4x16KB fence-preserving) sampling on >64KB blobs.
package secvec
