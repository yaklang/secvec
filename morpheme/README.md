# SecVec morpheme API

The streaming implementation moved to `github.com/yaklang/minirehs/morpheme`.
Existing callers can keep importing `github.com/yaklang/secvec/morpheme`.
Both import paths share the same types, workspace and method set.
The vector schema identifier stays `secvec.morpheme.v1`. Run the parser and
reducer tests in the Minirehs module with `go test ./morpheme`.

## 1. Epistemic Stratification & Responsibility Boundary

The kernel enforces a strict separation across six epistemic tiers:

| Tier | Layer | Package | Responsibility |
|---:|---|---|---|
| 1 | `TierObservedFact` | `morpheme` | Raw byte intervals `[RawStart, RawEnd)`, UTF-8 validity, physical vs semantic boundaries |
| 2 | `TierLexicalCandidate` | `morpheme` | Language-agnostic `Atom` (Numeric with overflow-safe `MagKey`, dual-hash Identifier, multi-role `RoleMask` Symbol, Multilingual/Encoding spans) + first-class `BoundaryEvidence` (`Atom[i-1] -> Boundary[i] -> Atom[i]`) |
| 3 | `TierSyntaxStructure` | `morpheme` | Streaming `CompositeAtom` reduction (Routes A, B, C, and Hybrid BC) + `GrammarIsland` Streaming Partial AST (`LeftOpenFragment`, `RightOpenFragment`, `IncompleteCall`, `DetachedAttribute`, `EmbeddedLanguageFragment`, etc.) |
| 4 | `TierSemanticRelation` | `morpheme` | Bounded constant folding, 6-state evaluation lattice (`TruthUnknown`, `TruthConstantTrue`, `TruthConstantFalse`, `TruthNull`, `TruthInvalid`, `TruthOverflow`), inline byte-verified `StructSameIdentity`, and `Semantic128` (`Semantic32`/`Semantic64` Matryoshka prefixes) |
| 5 | Security Model Inference | `secvec` | Sidecar feature fusion, authorized `MorphemeSidecarModel` inference, CWE family attribution |
| 6 | Business / WAF Verdict | `secvec` | `DetectorAlert`, `Review`, `ShadowWouldBlock`, fail-safe handling of `Incomplete`/`Overflow` |

## 2. Single-Pass & Resource-Bounded Guarantees

- **Single-Pass Streaming**: `Workspace.FeedChunk(chunk)` processes raw bytes once in forward order. An incremental derived view (URL `%XX`/`+`, JSON `\uXXXX` + UTF-16 surrogates, HTML entities, and Unicode fullwidth/math-alphanumeric compatibility folding) forks lazily at the first transform-candidate byte in the **same byte loop** without re-scanning raw buffers.
- **Physical Chunk Determinism**: `StrengthPhysicalChunk` boundaries are recorded for telemetry only and masked out by `EffectiveKindMask()`. Arbitrary `1`-byte, `7`-byte, or `64`-byte chunk splits produce IEEE-754 bit-identical `Semantic128` vectors, `Atom`s, and `CompositeAtom`s.
- **Transport Isolation**: `Workspace.InsertTransportBoundary()` injects an impassable `StrengthTransport` barrier (`BoundHTTPField`) between dissected HTTP parameters/headers/cookies so tokens from adjacent HTTP fields never concatenate into cross-field false syntax.
- **Fixed `O(1)` Worker Memory & Zero Steady-State Allocations**: All ring buffers, bounded shift-reduce stacks (`MaxExprStackDepth = 16`), Top-K Grammar Island slots (`MaxGrammarIslands = 24`), and 16-slot inline byte-verified symbol tables live inline inside `Workspace` (`0 B/op`, `0 allocs/op` steady state).
- **Explicit Fail-Safe Overflow Status**: Exceeding `MaxInputBytes`, `MaxAtoms`, `MaxComposites`, `MaxStackDepth`, or `MaxDecodeBytes` sets `StatusOverflow*` (`Status.IsIncomplete() == true`), which `secvec` routes to `Incomplete + Review` (never silent allow or auto-block).

## 3. Reproducing Tests, Benchmarks & `B0..B6` Ablations

```sh
# In a Go workspace containing both modules, run from the SecVec root.
# Check the Minirehs kernel and SecVec compatibility surface side by side.
go test github.com/yaklang/minirehs/morpheme
CGO_ENABLED=0 go test github.com/yaklang/minirehs/morpheme
go test -tags minirehs_regions -v ./morpheme .
CGO_ENABLED=0 go test -tags minirehs_regions ./morpheme .

# Zero-alloc, scaling linearity (64B..64KB), route comparison, and pathological benchmarks
go test -tags minirehs_regions -bench="BenchmarkMorpheme|BenchmarkSecVecB0vsB5" -benchmem github.com/yaklang/minirehs/morpheme .

# Full offline B0..B6 ablation, 4-route comparison, 12-axis generalization & MI/learning runner
go run -tags minirehs_regions ./cmd/secvec-morpheme-eval -out-dir ./out
```
