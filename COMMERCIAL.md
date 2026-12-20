# SecVec 双重许可与商业授权说明 / Dual-Licensing & Commercial License Guide

**Copyright (c) 2026 yaklang.io**  
**SPDX-License-Identifier: `AGPL-3.0-only OR LicenseRef-Yaklang-Commercial`**

---

## 中文说明

### 1. 双重许可模式概述

`SecVec` 采用 **AGPL-3.0 开源协议** 与 **Yaklang 专有商业许可（Commercial License）** 双重许可（Dual-Licensing）模式发布。任何获取、使用、修改、链接或分发本项目的个人或组织，必须选择并严格遵守以下两种许可之一：

1. **GNU Affero 通用公共许可证第 3 版（仅限 v3.0，`AGPL-3.0-only`）**：完整条款见本仓库根目录 [LICENSE](LICENSE)；或
2. **Yaklang 书面商业许可协议（Commercial License）**：由著作权人 `yaklang.io` 另行签署的专有商业授权合同。

### 2. 单仓全覆盖资产范围

本仓库内的以下全部资产均受本双重许可约束（不因是否拆分独立子仓而豁免）：

- **检测与流量分析引擎源码**：所有 Go 与 C 源码文件，包括默认构建及各构建标签（如 `minirehs_regions`、`secvec_training`）下的载荷检测、单遍 HTTP 解析、Top-K 字段竞选、AST 语法消歧、GhostBits 检测、`AnalyzeExchangeInto` 请求-响应闭环分析、`FitHTTPBusiness` 业务画像、`EdgeGuard` 边缘隔离与 `telemetry` 组件；
- **内置模型权重与编译特征计划**：`assets/` 目录下的全部模型文件与参数产物（`*.svmodel`、`*.svhf`、`*.svhp`、`*.svc`）以及内嵌于源码中的预编译规则与特征表（在 AGPL-3.0 下构成程序本体及其对应源码 Corresponding Source 的不可分割部分）；
- **离线训练、清洗与评测工具链**：`cmd/` 与 `tools/` 目录下的全部特征提取、模型拟合、校准、回放及基准测试工具。

*例外说明*：仓库内引用的第三方公开测试样本与数据集（如 `examples/datasets/crawler_identity.LICENSE`）仍保留其各自的原始许可协议。

### 3. 何时可按 AGPL-3.0 免费使用

在满足 `AGPL-3.0-only` 全部义务的前提下，您可以免费使用、修改和分发 `SecVec`，典型场景包括：

- **同为 AGPL-3.0 开源的软件项目**：将 `SecVec` 集成至完整采用 `AGPL-3.0` 开源并向用户公开全部对应源码的项目；
- **学术研究、安全评测与纯内部技术验证**：在组织内部开展基准测试、离线算法研究或安全实验，且**不对外分发包含 `SecVec` 的闭源软件/硬件设备**，亦**不通过网络向外部第三方、租户或客户提供基于 `SecVec` 驱动的服务**（或虽提供网络服务但已按 AGPL-3.0 第 13 条公开整个服务系统的完整对应源码）。

### 4. 何时必须获取商业授权（Commercial License）

若您不希望或无法按照 `AGPL-3.0`（含第 13 条网络交互源码公开条款）开放您自身产品或平台的完整源代码，则在开展以下任一商业活动前，**必须先向 `yaklang.io` 获取书面商业授权**：

1. **闭源软硬件安全设备与私有化产品交付**：将 `SecVec` 代码或内置模型权重编译、静态/动态链接、封装或随附于闭源 WAF 硬件/软件、NDR 流量探针、API 网关、EDR/XDR 探针、SIEM/SOC 平台或私有化商业安装包中向客户交付；
2. **公有云 SaaS、云 WAF/CDN 或托管安全服务（MSSP）**：通过互联网或专网向第三方客户/租户提供调用或依赖 `SecVec` 检测能力的托管网关、云安全防护、流量分诊或在线扫描服务，而不公开整个服务栈源码；
3. **OEM 内核集成与模型权重商业再分发**：将 `SecVec` 作为商业 SDK 组件授权给下游客户，或在闭源商业产品中分发本仓库内置（或基于本仓库工具链衍生重训并配合本引擎运行）的 `.svmodel` / `.svhf` / `.svhp` / `.svc` 模型权重；
4. **商业专利保障、SLA 技术支持与高阶模型订阅**：需要明确的商业专利许可承诺、企业级质量担保、垂直行业低误报定制模型包（如 `SVHSRM01` 语义精排权重）或私有流量校准支持。

### 5. 专利、商标与历史版本声明

- **专利权保留**：除在严格遵守 `AGPL-3.0-only` 条款下的法定范围，或经 `yaklang.io` 签署生效的书面商业许可协议明确授予外，本项目不授予任何明示或默示的专利许可。未经有效许可将本项目技术方案用于闭源商业产品或托管服务的，著作权人及专利权人保留追究著作权侵权与专利侵权的全部权利。
- **商标权保留**：本协议不授予使用 `SecVec`、`Yaklang`、`Yakit` 名称、标识或商标进行商业背书、产品命名或市场宣传的权利。
- **版本演进说明**：本次协议切换前已公开发布的历史版本标签（Tags）在该历史快照下仍适用其发布时所附带的许可证；自本次协议变更提交起，当前及后续所有版本、提交、模型更新与衍生修改均统一适用本 **AGPL-3.0 + 商业双许可**。

### 6. 商业授权联系渠道

- **权利人**：`yaklang.io`
- **官方网站**：<https://yaklang.io> · <https://secvec.yaklang.com>
- **项目主页与商务咨询**：通过 <https://yaklang.io> 官方商务渠道或 <https://github.com/yaklang/secvec> 联系团队获取 OEM / 企业商业授权方案。

---

## English Guide

### 1. Dual-Licensing Overview

`SecVec` is dual-licensed under the **GNU Affero General Public License v3.0 only (`AGPL-3.0-only`)** and a **Commercial License** from `yaklang.io`. Anyone using, copying, modifying, linking, deploying, or distributing `SecVec` must elect and comply with one of the following options:

1. **GNU Affero General Public License v3.0 (`AGPL-3.0-only`)**: Full verbatim terms are provided in [LICENSE](LICENSE); **OR**
2. **Yaklang Commercial License**: A separate written commercial license agreement executed with `yaklang.io`.

### 2. Scope of Covered Assets

All proprietary assets maintained in this unified repository are governed by this Dual License:

- **Engine & Library Source Code**: All Go and C source files across default and build-tagged configurations (`minirehs_regions`, `secvec_training`, payload and HTTP detectors, AST verifiers, `AnalyzeExchangeInto`, `FitHTTPBusiness`, `EdgeGuard`, and `telemetry`);
- **Embedded Model Weights & Feature Plans**: All model artifacts and parameters under `assets/` (`*.svmodel`, `*.svhf`, `*.svhp`, `*.svc`) and compiled feature plans, which form integral parts of the Program and its Corresponding Source under AGPL-3.0;
- **Offline Training, Cleaning & Evaluation Tools**: All utilities and scripts under `cmd/` and `tools/`.

*Exception*: Third-party test fixtures and datasets (such as `examples/datasets/crawler_identity.LICENSE`) retain their respective upstream licenses.

### 3. When AGPL-3.0 Applies (Free Use)

You may use `SecVec` free of charge under `AGPL-3.0-only` provided you honor all obligations of AGPL-3.0, including:

- Integrating `SecVec` into an open-source application or gateway whose entire combined work is distributed under `AGPL-3.0`;
- Academic research, reproducible benchmarking, and internal evaluation where you neither distribute proprietary software/appliances incorporating `SecVec` nor offer remote network interaction with a modified or integrated service to external users without providing the complete Corresponding Source under AGPL-3.0 Section 13.

### 4. When a Commercial License Is Required

You **must** obtain a written Commercial License from `yaklang.io` if you wish to do any of the following without disclosing the complete source code of your combined application, appliance, or service platform under `AGPL-3.0`:

1. **Proprietary Appliances & On-Premises Software**: Shipping `SecVec` (or its bundled `assets/*` model weights) inside closed-source WAF, NDR, API gateway, agent, SIEM/SOC, or enterprise security software/hardware;
2. **SaaS, Cloud Edge & Managed Security Services**: Operating `SecVec` as part of a hosted cloud service, managed proxy/WAF, or network-accessible security platform for external customers or tenants without AGPL-3.0 Section 13 source disclosure;
3. **OEM SDKs & Commercial Model Redistribution**: Embedding `SecVec` into a commercial SDK or redistributing bundled/derivative `.svmodel` / `.svhf` / `.svhp` / `.svc` artifacts within proprietary products;
4. **Commercial Patent Grants, Warranties & Enterprise Model Feeds**: Receiving commercial warranties, patent assurance, enterprise semantic ranker weights (e.g., `SVHSRM01`), or private calibration support.

### 5. Patents, Trademarks & Historical Tags

- **Patents**: No express or implied patent license is granted outside strict compliance with `AGPL-3.0-only` or a signed Commercial License with `yaklang.io`.
- **Trademarks**: `SecVec`, `Yaklang`, and `Yakit` trademarks and logos remain the exclusive property of `yaklang.io`.
- **Historical Releases**: Historical Git tags published prior to this license change remain under the license text shipped in those tags. This commit and all subsequent releases, models, and modifications are governed by this Dual License.

### 6. Contact

- **Copyright Holder**: `yaklang.io`
- **Web**: <https://yaklang.io> · <https://secvec.yaklang.com>
- **Repository**: <https://github.com/yaklang/secvec>
