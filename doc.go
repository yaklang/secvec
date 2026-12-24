// Copyright (c) 2026 yaklang.io
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Yaklang-Commercial

// Package secvec turns byte sequences and HTTP requests into security
// features, classifications and evidence for offline or shadow analysis.
// The built-in models run locally on the CPU. Both CGO_ENABLED=0 and
// CGO_ENABLED=1 are supported.
//
// # Payloads
//
// Load [DefaultPayloadModel] once. Use [Model.DetectPayload] for the native
// document decision or [Model.DetectPayloadResult] with [PayloadResultOptions]
// for a detached [DetectionResult]. Evidence uses half-open byte offsets into
// the input. [AnalyzeDocument] describes the surrounding content. To inspect
// features directly, [EmbedPayload2x] returns a 128-dimensional [PVec2x].
// The 64, 128 and 256 dimensional spaces share prefixes. Choose the model
// for the input space and dimension.
//
// # HTTP requests
//
// Build with -tags minirehs_regions for DefaultHTTPDetector and
// DefaultHTTPScreenConfig. Supply one independently delimited HTTP/1
// representation per call. A trusted adapter must convert HTTP/2 and HTTP/3
// upstream and report capture completeness. Set HTTPFramingOptions.WireMessage
// for wire input. DetectResultInto returns owned data. DetectInto borrows
// region storage until the next scan or Close. ShadowInto also returns
// detached policy advice. Keep one workspace per processing lane, close it
// after use and share only immutable plans and models.
//
// # Interpretation
//
// Check errors, coverage and review flags before acting. RiskScore is
// meaningful within a risk source and model version. It carries no deployment
// prior. [DetectionResult.Recommend] applies a caller's [DetectionPolicy].
// Neither a recommendation nor a shadow decision changes traffic.
//
// The secvec_training build tag exposes additional offline feature and
// training tools. Optional rankers require separate model files. See the
// [integration examples] for both entry points and worker lifetimes.
//
// [integration examples]: https://github.com/yaklang/secvec/tree/v0.4.0/examples
package secvec
