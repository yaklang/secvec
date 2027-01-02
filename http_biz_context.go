package secvec

import (
	"math"
	"math/bits"
	"unicode/utf8"
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// HTTPBizDomain identifies the high-level business system or functional plane
// targeted by an HTTP request, response transaction, or access-log entry.
type HTTPBizDomain string

const (
	BizDomainUnknown        HTTPBizDomain = ""
	BizDomainPayment        HTTPBizDomain = "payment"         // 支付、清结算与金融交易系统
	BizDomainIAM            HTTPBizDomain = "iam"             // 身份认证与权限中心
	BizDomainCommerce       HTTPBizDomain = "commerce"        // 电商交易、订单与仓储物流履约
	BizDomainAccount        HTTPBizDomain = "account"         // 用户账户与客户实名档案
	BizDomainAIService      HTTPBizDomain = "ai_service"      // 大模型推理与智能体服务
	BizDomainDataFile       HTTPBizDomain = "data_file"       // 文件存储传输与批量数据报表
	BizDomainContent        HTTPBizDomain = "content"         // 内容检索、发布与前端资源
	BizDomainAdminOps       HTTPBizDomain = "admin_ops"       // 运维管理后台、云原生与配置监控
	BizDomainIntegration    HTTPBizDomain = "integration"     // 开放网关、gRPC/SOAP/GraphQL 与 Webhook 集成
	BizDomainWorkflowCollab HTTPBizDomain = "workflow_collab" // 企业协同、工单审批、消息触达与预约服务
)

// HTTPBizAction identifies the specific business action within an HTTPBizDomain.
type HTTPBizAction string

const (
	BizActUnknown HTTPBizAction = ""

	// Payment, Settlement & Fintech actions
	BizActPayCreate             HTTPBizAction = "pay_create"             // 收银下单 / 发起扣款支付
	BizActPayCallback           HTTPBizAction = "pay_callback"           // 三方支付异步通知 / 回调验签
	BizActRefund                HTTPBizAction = "refund"                 // 申请退款 / 交易冲正逆向
	BizActWithdrawTransfer      HTTPBizAction = "withdraw_transfer"      // 提现 / 转账 / 薪资批量代付
	BizActCardBindVerify        HTTPBizAction = "card_bind_verify"       // 银行卡绑定 / 四要素鉴权
	BizActBillQuery             HTTPBizAction = "bill_query"             // 账单 / 资金流水 / 对账查询
	BizActInvoiceIssue          HTTPBizAction = "invoice_issue"          // 电子发票开具 / 税务结算
	BizActTradeOrder            HTTPBizAction = "trade_order"            // 证券 / 撮合盘口交易委托与询价
	BizActSubscriptionAutodebit HTTPBizAction = "subscription_autodebit" // 签约代扣 / 定期订阅扣费授权

	// Identity & Access Management (IAM) actions
	BizActLoginSSO        HTTPBizAction = "login_sso"        // 账号登录 / OAuth / SSO / Passkey 认证
	BizActRegister        HTTPBizAction = "register"         // 账号注册 / 开户激活
	BizActPasswordReset   HTTPBizAction = "password_reset"   // 密码修改 / 找回重置
	BizActMFAOTP          HTTPBizAction = "mfa_otp"          // 短信验证码 / MFA 多因素核验
	BizActTokenExchange   HTTPBizAction = "token_exchange"   // 令牌刷新 / API Key 换取
	BizActPrivilegeManage HTTPBizAction = "privilege_manage" // 角色分配 / 权限策略变更
	BizActLogoutRevoke    HTTPBizAction = "logout_revoke"    // 账号登出 / 会话与令牌吊销

	// E-Commerce & Supply-Chain Fulfillment actions
	BizActCartQuote         HTTPBizAction = "cart_quote"         // 购物车变更 / 价格试算
	BizActOrderCheckout     HTTPBizAction = "order_checkout"     // 订单提交 / 结算创建
	BizActOrderQuery        HTTPBizAction = "order_query"        // 订单列表 / 状态详情查询
	BizActCouponPromo       HTTPBizAction = "coupon_promo"       // 优惠券领取 / 核销 / 秒杀营销
	BizActShippingLogistics HTTPBizAction = "shipping_logistics" // 收货地址 / 仓储库存(WMS) / 物流履约

	// Account & Customer Profile actions
	BizActProfileRead   HTTPBizAction = "profile_read"   // 客户资料 / 实名档案读取
	BizActProfileUpdate HTTPBizAction = "profile_update" // 客户资料 / 偏好修改
	BizActKYCVerify     HTTPBizAction = "kyc_verify"     // 实名认证 / 证件资质核验

	// AI / LLM / Agent Service actions
	BizActChatCompletion HTTPBizAction = "chat_completion" // 对话补全 / Responses 生成式推理
	BizActEmbeddingRAG   HTTPBizAction = "embedding_rag"   // 向量生成 / 知识库检索重排
	BizActAgentToolCall  HTTPBizAction = "agent_tool_call" // Agent 工具调用 / MCP 会话

	// Data Report & File Transfer actions
	BizActFileUpload   HTTPBizAction = "file_upload"   // 文件 / 媒体附件上传
	BizActFileDownload HTTPBizAction = "file_download" // 文件 / 制品下载
	BizActBulkExport   HTTPBizAction = "bulk_export"   // 批量报表导出 / BI 数据集导出备份

	// Content & Search actions
	BizActSearchQuery    HTTPBizAction = "search_query"    // 搜索检索 / 目录筛选过滤
	BizActContentPublish HTTPBizAction = "content_publish" // 发帖评论 / CMS 富文本与模板发布
	BizActStaticAsset    HTTPBizAction = "static_asset"    // 静态前端资源加载

	// Admin, Cloud-Native & DevOps actions
	BizActAdminControl  HTTPBizAction = "admin_control"  // 后台管理 / CI-CD 发布与集群运维操作
	BizActConfigUpdate  HTTPBizAction = "config_update"  // 系统配置 / 镜像策略 / 特性开关变更
	BizActHealthMetrics HTTPBizAction = "health_metrics" // 健康探针 / PromQL 监控遥测与链路指标

	// Open Gateway & Webhook Integration actions
	BizActWebhookNotify HTTPBizAction = "webhook_notify" // Webhook 事件回调推送
	BizActRPCGateway    HTTPBizAction = "rpc_gateway"    // 统一 API 网关 / gRPC / SOAP / GraphQL 路由分发

	// Enterprise Workflow, Collaboration & Booking actions
	BizActTicketApproval   HTTPBizAction = "ticket_approval"   // 客服工单 / OA 审批流转
	BizActNotificationSend HTTPBizAction = "notification_send" // 短信 / 邮件 / Push 消息触达推送
	BizActBookingReserve   HTTPBizAction = "booking_reserve"   // 预约挂号(HIS/EHR) / 酒店票务预订
)

// HTTPAppEncryptionKind identifies the application-layer payload encryption scheme
// observed inside an HTTP packet (independent of transport-layer TLS).
type HTTPAppEncryptionKind string

const (
	AppEncNone                HTTPAppEncryptionKind = ""
	AppEncJWE                 HTTPAppEncryptionKind = "jwe"                   // RFC 7516 JWE 5-part compact or JSON serialization
	AppEncJSONAEADEnvelope    HTTPAppEncryptionKind = "json_aead_envelope"    // Financial/mobile JSON digital envelope (WeChatPay V3 AEAD, Alipay AES, encData+iv)
	AppEncNationalSMEnvelope  HTTPAppEncryptionKind = "national_sm_envelope"  // 国密 SM2/SM4/SM3 digital envelope or cipher header
	AppEncGatewayCipherHeader HTTPAppEncryptionKind = "gateway_cipher_header" // RFC 8188 aes128gcm/aesgcm Content-Encoding or X-Encrypt*/X-Cipher* headers
	AppEncPGPPKCS7COSE        HTTPAppEncryptionKind = "pgp_pkcs7_cose"        // PGP MESSAGE, application/pkcs7-mime, or application/cose encrypted payload
	AppEncOpaqueCiphertext    HTTPAppEncryptionKind = "opaque_ciphertext"     // High-entropy full-body Base64, Hex, or Binary ciphertext (excluding compression/media/JWS)
)

// HTTPBizModalities records which protocol channels were available in the input
// (e.g. wire packet vs access log) and which channels contributed positive evidence.
type HTTPBizModalities uint8

const (
	BizModMethod     HTTPBizModalities = 1 << iota // HTTP request method
	BizModPath                                     // URI path segments
	BizModQuery                                    // URI query parameter names/values
	BizModHeaders                                  // HTTP request/response headers
	BizModReqBody                                  // Structured or raw HTTP request body
	BizModRespStatus                               // HTTP response status code
	BizModRespBody                                 // Structured or raw HTTP response body
)

// HTTPBusinessContext is a detached, zero-retention classification of the
// target business system, functional operation, and application-layer payload
// encryption status.
type HTTPBusinessContext struct {
	Domain               HTTPBizDomain         `json:"domain,omitempty"`
	Action               HTTPBizAction         `json:"action,omitempty"`
	CNName               string                `json:"cn_name,omitempty"`
	Confidence           float32               `json:"confidence,omitempty"`
	Criticality          uint8                 `json:"criticality,omitempty"` // 0=unknown, 1=low, 2=normal, 3=high, 4=tier-0(funds/auth/admin)
	Modalities           HTTPBizModalities     `json:"modalities,omitempty"`
	Evidence             HTTPBizModalities     `json:"evidence,omitempty"`
	AppEncrypted         bool                  `json:"app_encrypted,omitempty"`
	EncryptionKind       HTTPAppEncryptionKind `json:"encryption_kind,omitempty"`
	EncryptionConfidence float32               `json:"encryption_confidence,omitempty"`
}

// Known reports whether a concrete business domain and action were identified.
func (b HTTPBusinessContext) Known() bool {
	return b.Domain != "" && b.Action != "" && b.Confidence > 0
}

// HTTPBusinessRule overrides detection confidence cuts and review escalation
// for a specific business domain (and optional specific action).
type HTTPBusinessRule struct {
	Domain                HTTPBizDomain
	Action                HTTPBizAction // empty matches all actions in Domain
	MinBizConfidence      float32       // minimum Business.Confidence required to activate this rule (default 0.45)
	Policy                DetectionPolicy
	EscalateReviewToAlert bool     // escalate ambiguous Review decisions on high-value endpoints (e.g. payment/refund)
	ForceBlockFamilies    []string // attack families that always block on this business function when Alert=true
}

// ApplyBusinessPolicy evaluates a DetectionResult under business-aware policy
// rules, falling back to defaultPolicy when no business rule matches.
func ApplyBusinessPolicy(res DetectionResult, defaultPolicy DetectionPolicy, rules []HTTPBusinessRule) (Recommendation, error) {
	selected := defaultPolicy
	var matched *HTTPBusinessRule
	if biz := res.Business; biz != nil && biz.Known() {
		bestSpec := 0
		for i := range rules {
			r := &rules[i]
			if r.Domain != "" && r.Domain != biz.Domain {
				continue
			}
			if r.Action != "" && r.Action != biz.Action {
				continue
			}
			minConf := r.MinBizConfidence
			if minConf <= 0 {
				minConf = 0.45
			}
			if biz.Confidence < minConf {
				continue
			}
			spec := 1
			if r.Domain != "" {
				spec += 2
			}
			if r.Action != "" {
				spec += 4
			}
			if spec > bestSpec {
				bestSpec = spec
				matched = r
			}
		}
	}
	if matched != nil && matched.Policy != (DetectionPolicy{}) {
		selected = matched.Policy
	}
	rec, err := res.Recommend(selected)
	if err != nil {
		return rec, err
	}
	if matched != nil {
		if matched.EscalateReviewToAlert && rec.Review && !rec.Alert && res.Coverage.Complete &&
			res.Coverage.Issues == 0 && !res.Coverage.UnsupportedRequestLine &&
			res.Uncertainty&(IncompleteDetection|UnverifiedCapture) == 0 {
			rec.Alert = true
			rec.Review = false
		}
		if rec.Alert && res.Coverage.Complete && res.Coverage.Issues == 0 && res.Family != "" &&
			res.Uncertainty&(IncompleteDetection|UnverifiedCapture|RequiresFieldContext) == 0 {
			for _, fam := range matched.ForceBlockFamilies {
				if fam == res.Family {
					rec.Block = true
					rec.Review = false
					break
				}
			}
		}
	}
	return rec, nil
}

// ==================== 6144-Dim BizVector Coordinate Map ====================
//
// Block 0     (Dims    0..  63): Protocol framing, URI geometry, MIME, value shapes & conjunctions
// Block 1-2   (Dims   64.. 191): 128-bit compiled URI path morpheme DFA (bizPathMask128 lo+hi)
// Block 3-4   (Dims  192.. 319): 128-bit compiled Query/Body key morpheme DFA (bizKeyLiteralMask lo+hi)
// Block 5     (Dims  320.. 383): 64-bit compiled RPC dispatch / GraphQL root DFA
// Block 6     (Dims  384.. 447): 64-bit compiled HTTP response body/schema DFA
// Block 7-10  (Dims  448.. 703): 256-bucket FNV-1a positional First Semantic URI Segment hashes
// Block 11-22 (Dims  704..1471): 768-bucket FNV-1a general normalized URI path segment hashes
// Block 23-34 (Dims 1472..2239): 768-bucket FNV-1a camelCase/snake_case URI path subword hashes
// Block 35-46 (Dims 2240..3007): 768-bucket FNV-1a parameter/JSON key & camelCase subword hashes
// Block 47-51 (Dims 3008..3327): 320-bucket FNV-1a microservice Host subdomain subword hashes
// Block 52-55 (Dims 3328..3583): 256-bucket FNV-1a RPC dispatch / GraphQL root / Response key subword hashes
// Block 56-63 (Dims 3584..4095): 512-bucket Single-Pass Cross-Channel Interaction hashes (Verb×Morpheme, Verb×LeadSeg, Host×LeadSeg/Key)
// Block 64-71 (Dims 4096..4607): 512-bucket Degree-2 Morpheme×Morpheme polynomial conjunctions
// Block 72-83 (Dims 4608..5375): 768-bucket Ordered URI path segment bigrams (Seg_{k-1} -> Seg_k)
// Block 84-91 (Dims 5376..5887): 512-bucket Positional LeadSeg × Parameter/JSON Key interactions
// Block 92-95 (Dims 5888..6143): 256-bucket Host Subdomain × Semantic Morpheme interactions

const (
	bizDimMethodGET = iota
	bizDimMethodPOST
	bizDimMethodPUT
	bizDimMethodPATCH
	bizDimMethodDELETE
	bizDimMethodHEAD
	bizDimMethodOPTIONS
	bizDimPathRoot
	bizDimPathDepth1
	bizDimPathDepth2
	bizDimPathDepth3
	bizDimPathDepth4Plus
	bizDimPathAPIVersion
	bizDimPathStaticExt
	bizDimPathContentPrefix
	bizDimPathGRPCShape
	bizDimPathEntityIDSeg
	bizDimCTJSON
	bizDimCTForm
	bizDimCTMultipart
	bizDimCTGraphQL
	bizDimCTGRPCProto
	bizDimCTXMLSOAP
	bizDimCTTextPlain
	bizDimTEChunked
	bizDimQueryCnt1Plus
	bizDimQueryCnt3Plus
	bizDimQueryCnt6Plus
	bizDimBodyKeyCnt1Plus
	bizDimBodyKeyCnt3Plus
	bizDimBodyKeyCnt6Plus
	bizDimHasAuthHdr
	bizDimHasSigHdr
	bizDimHasRPCOpHdr
	bizDimRespPresent
	bizDimResp200
	bizDimResp201Or204
	bizDimResp3xx
	bizDimResp401Or403
	bizDimResp4xx5xx
	bizDimRespCTJSON
	bizDimRespCTHTML
	bizDimRespCTEventStream
	bizDimRespAttachment
	bizDimRespFHIRorAuthChal
	bizDimValMoneyNumeric
	bizDimValCurrencyOrSide
	bizDimValCallbackURL
	bizDimValLLMRole
	bizDimAppEncrypted
	bizDimNonBizProbePath
	bizDimGraphQLIntrospectOnly
	bizDimHasPathMorpheme
	bizDimHasKeyMorpheme
	bizDimHasDispatchOrHost
	bizDimHasRespMorpheme
	bizDimPathAndKeyBoth
	bizDimPathAndRespBoth
	bizDimKeyAndRespBoth
	bizDimMultiMorpheme2Plus
	bizDimQueryKeyMorpheme
	bizDimBodyKeyMorpheme
	bizDimIsWriteVerb
	bizDimIsReadVerb
)

// Morpheme bit indices (0..87) shared across compiled 128-bit DFAs.
const (
	bizCuePay = iota
	bizCueRefund
	bizCueWithdraw
	bizCueCallback
	bizCueCardBind
	bizCueBill
	bizCueInvoice
	bizCueTradeOrder
	bizCueSubAutodebit
	bizCueAmount
	bizCueTradeNo
	bizCueSign

	bizCueLogin
	bizCueRegister
	bizCuePwdReset
	bizCueMFAOTP
	bizCueToken
	bizCuePrivilege
	bizCueLogout
	bizCueCredential

	bizCueCart
	bizCueOrder
	bizCueCheckout
	bizCueCoupon
	bizCueLogistics
	bizCueSKUQty

	bizCueProfile
	bizCueKYC
	bizCuePIIField

	bizCueAIChat
	bizCueAIEmbed
	bizCueAITool
	bizCueAIPromptKey

	bizCueUpload
	bizCueDownload
	bizCueExport

	bizCueSearch
	bizCuePublish
	bizCueStatic

	bizCueAdmin
	bizCueConfig
	bizCueHealth

	bizCueWebhook
	bizCueRPCGateway

	bizCueTicketApproval
	bizCueNotificationSend
	bizCueBookingReserve

	// High-specificity vertical & OpenAPI morphemes (bits 47..95 -> spanning lo & hi of 128-bit LiteralMask!)
	bizCueStripeIssuing       // 47
	bizCueStripeTerminal      // 48
	bizCueStripePaymentIntent // 49
	bizCueStripePayoutDispute // 50
	bizCueStripeTaxBilling    // 51
	bizCueISO20022Wire        // 52
	bizCueLedgerAccounting    // 53
	bizCuePayrollHR           // 54

	bizCueOAuthOIDCSAML   // 55
	bizCueWebAuthnPasskey // 56
	bizCueOrgIAMProject   // 57
	bizCueSessionGrantRev // 58

	bizCueOscarCatalogue // 59
	bizCueOscarBasket    // 60
	bizCueWMSInventory   // 61
	bizCueShippingAddr   // 62
	bizCueOrderReturn    // 63

	// --- 64..95 (hi word of 128-bit LiteralMask!) ---
	bizCueOpenAIResponses  // 64
	bizCueOpenAIFineTune   // 65
	bizCueOpenAIEvals      // 66
	bizCueOpenAIVectorRAG  // 67
	bizCueOpenAIAudioImage // 68
	bizCueMCPAgentFlow     // 69

	bizCueFHIRClinical    // 70
	bizCueFHIRMedication  // 71
	bizCueFHIRAppointment // 72
	bizCueCLMContract     // 73
	bizCueOAApproval      // 74

	bizCueK8sClusterDeploy // 75
	bizCueCICDRunnerPipe   // 76
	bizCueSchemaIDLReg     // 77
	bizCueSpringORMConfig  // 78
	bizCuePromOTelMetrics  // 79
	bizCueAuditSIEMLog     // 80
	bizCueCloudFinOpsCost  // 81

	bizCueBILakehouseChart  // 82
	bizCueS3MultipartBlob   // 83
	bizCueCMSDocsWiki       // 84
	bizCueCommunityThread   // 85
	bizCueGenericPagination // 86
	bizCueNonBizHarness     // 87
)

var bizPathMask128 = func() *ragel.LiteralMask {
	var specs []ragel.LiteralBit
	add := func(bit int, words ...string) {
		for _, w := range words {
			specs = append(specs, ragel.LiteralBit{Bit: bit, Text: w})
		}
	}
	add(bizCuePay, "/pay/", "/pay?", "/payment", "/cashier", "/charge", "/prepay", "/unifyorder", "/unifiedorder", "/acquire", "/deduct", "/alipay", "/wxpay", "/wechatpay", "/pay/transactions", "/v3/pay/", "/checkout/pay", "zfsb", "zfsubmitted")
	add(bizCueRefund, "/refund", "/chargeback", "/reversal", "/cancel_pay", "/cancel-pay", "/return_money", "/disputes", "pacs.004", "tkapply")
	add(bizCueWithdraw, "/withdraw", "/payout", "/transfer", "/remit", "/disburse", "/cashout", "/cash-out", "/settlement", "/batch_payout", "/batch-payout", "pain.001", "pacs.008")
	add(bizCueCallback, "/pay/notify", "/pay_notify", "/payment/notify", "/pay/callback", "/payment/callback", "/alipay/notify", "/wxpay/notify", "/notify/wechat", "/stripe/webhook", "/notify_url", "/notify/callback", "/attach_payment", "/payment_sessions")
	add(bizCueCardBind, "/bindcard", "/bind-card", "/bind_card", "/bankcard", "/bank-card", "/bank_card", "/bank_accounts", "/bank-accounts", "/external_accounts", "/card/verify", "/card/bind", "/payment_methods", "/payment-methods", "/sources", "/cards")
	add(bizCueBill, "/bill", "/statement", "/reconcil", "reconciliation", "/transactions", "/transactions/txn", "source_transactions", "/balance", "/wallet", "/account/log", "/positions", "/position", "/portfolio/", "/margin/", "camt.053", "semt.017", "/topups")
	add(bizCueInvoice, "/invoice", "/fapiao", "/tax/bill", "/tax-invoice", "/e-invoice", "/einvoice", "fpissue")
	add(bizCueTradeOrder, "/orderbook", "/trade/order", "/trading/", "/brokerage", "/securities", "/market/order", "/quant/", "/v3/order", "/order?")
	add(bizCueSubAutodebit, "/subscriptions", "/subscription", "/subscription_items", "/subscription_schedules", "/mandate", "/autopay", "/auto-debit", "/auto_debit", "/direct-debit", "/direct_debit", "/recurring", "/pap/contract", "/papay/")

	add(bizCueLogin, "/login", "/signin", "/sign-in", "/sign_in", "/sso", "/cas/", "/authenticate", "/auth/session", "/v1/sessions", "jscode2session", "yhdl")
	add(bizCueRegister, "/register", "/signup", "/sign-up", "/sign_up", "/enroll", "/onboarding")
	add(bizCuePwdReset, "/password/reset", "/reset-password", "/reset_password", "/reset-request", "/forgot-password", "/forgot_password", "/change-password", "/change_password", "/change_passwd", "/reset_passwd", "/password/change")
	add(bizCueMFAOTP, "/mfa", "/mfa/send", "/otp/send", "/2fa", "/totp", "/otp", "/sms/code", "/sms_code", "/send-code", "/send_code", "/verify-code", "/verify_code", "/captcha")
	add(bizCueToken, "/oauth/token", "/oauth2/token", "/token/refresh", "/refresh-token", "/refresh_token", "/token/exchange", "/session/import", "/sessions/import", "/apikey", "/api-key", "/sts/assume")
	add(bizCuePrivilege, "/role", "/roles", "/permission", "/iam/policy", "/iam/grant", "/acl", "/privilege", "/rbac", "/policies/", "accesscontextmanager", "authconfigservice", "conditionevaluator", "iam.policy", "iam.gateway", "qxgl")
	add(bizCueLogout, "/logout", "/signout", "/sign-out", "/sign_out", "/oauth/revoke", "/oauth2/revoke", "/token/revoke", "/auth/revoke", "/session/revoke", "/sessions/invalidate", "/session/logout")

	add(bizCueCart, "/cart", "/basket", "/quote", "/quotes/", "/pricing", "validatecart", "checkoutvalidator", "shoppingcart", "storefront")
	add(bizCueCheckout, "/checkout", "/place-order", "/place_order", "/submit-order", "/submit_order", "/feeds/orders", "/buy", "/points/redeem", "ddsubmit")
	add(bizCueOrder, "/order/", "/orders", "/purchase", "/retail/order", "/currencies", "/api/items/", "/catalog/sync")
	add(bizCueCoupon, "/coupon", "/voucher", "/promo", "/promotion", "/redeem", "/seckill", "/flash-sale", "/campaign")
	add(bizCueLogistics, "/shipping", "/logistics", "/delivery", "/address", "/shipment", "/fulfill", "/waybill", "kcgl")

	add(bizCueProfile, "/profile", "/account", "/api/user", "/users/lookup", "/media/avatars", "/user/info", "/userinfo", "/member", "/users/me", "/api/me", "/customer", "/contacts", "/subscribers/", "/portfolios/", "/directory/query", "query_account", "khzl")
	add(bizCueKYC, "/kyc", "/realname", "/real-name", "/real_name", "/identity/verify", "/verification_sessions", "/idcard", "/ocr/id", "/session/restore", "getphonenumber")

	add(bizCueAIChat, "/chat/completions", "/chat-messages", "/v1/messages", "/completions", "/api/chat", "/v1/chat", "/ai/chat", "/ai/", "multilingual-chat", "/generate", "/converse", "/llm/", "/aigc/", "/live/sessions/")
	add(bizCueAIEmbed, "/embeddings", "/rerank", "/vector/", "/vectordb/", "/collections/", "/points/query", "/rag/", "/knowledge/", "/retrieve")
	add(bizCueAITool, "/mcp", "/agents/", "/agent/", "/tool_call", "/tools/call", "/templates/eval", "/templates/compile", "/assistant", "/workflow/run")

	add(bizCueUpload, "/upload", "/upload8", "/upload9", "/multipart", "/import", "/ingest", "/bi-exports/", "/attachment", "/b2b/xml-import", "/media/convert", "/subtitles/upload", "/file/replace", "wjsc")
	add(bizCueDownload, "/download", "/files/", "/blob/", "/object/", "/objects/", "/storage/", "/exports/", "/backups/", "/artifact", "/reports/download", "/pdf/render", "/content/preview", "/localization/messages", ".xlsx", ".sql.gz")
	add(bizCueExport, "/export", "/api/export", "/bulk/", "inventory-reconcile", "/data/query", "/analytics/filter", "/xml/search", "/backup", "/dump", "/report/download", "/reports/export", "/reports", "/api/report", "/batch-export", "/batch_export", "bbdc")

	add(bizCueSearch, "/search", "/_search", "/suggest", "/autocomplete", "/discover", "/products/list", "/catalog", "/grading/rubrics", "/items/filter", "/products", "/locales")
	add(bizCuePublish, "/comment", "/posts", "/blog/", "/community/", "/forum/", "/publish", "/article", "/reply", "/feedback", "/notes", "/legacy/submit", "/courses/instructor", "/review", "/templates/render", "/template/preview", "/api/template", "/editor/", "/render", "/share")

	add(bizCueAdmin, "/admin", "/console", "/manage", "/backoffice", "/internal/", "/api/internal", "/api/exec", "/ops/", "/cdn/purge", "/region-cache/", "/rc-validation", "/docker-metadata", "/queryjobs/", "/releases/", "/deployments", "/permits", "/users/ban", "/backup/", "/billing/alerts", "validationbroker", "longrunning.operations", "deleteoperation", "/topologies/")
	add(bizCueConfig, "/config", "/settings", "/feature-flag", "/system/", "/preference", "/registry/images/", "/policy/config", "/v1/projects", "/waf/rules", "/rules/eval", "/debug/", "/billing/meters", "/saved_queries", "/sigma/", "/report_types/", "quotacontroller", "serviceusage", "contractservice", "validateidl")
	add(bizCueHealth, "/health", "/healthz", "/readyz", "/livez", "/metrics", "/ping", "/__vite_ping", "/actuator/", "/telemetry", "/traces", "/monitors", "/targets/", "/meters/readings", "/proxy/check", "/usage/", "metricdescriptor", "monitoredresource", "observability")

	add(bizCueWebhook, "/webhook", "/integrations/", "/callback", "/hook/", "/hooks/", "/feeds/", "/advisories/push", "/build-hook", "/syndication/")
	add(bizCueRPCGateway, "/graphql", "/jsonrpc", "/rpc", "/gateway", "/router/rest", "/cgi-bin", "/bff/", "/soap/", "/ws", "/realtime/dispatch", "/realtime/frame", "/edge/dispatch", "/edge/forward", "/gateway/proxy", "/api-gw/", "/api/unified", "/svc/", "/ws/soap", "/grpcweb/", "/remoting/", "/worker/tasks", "gatewayservice", "httpinvoker", "dubbo", "wsdl", "servicemanager")

	add(bizCueTicketApproval, "/ticket", "/helpdesk", "/approval", "/approve", "/workorder", "/work-order", "/oa/", "/support/cases", "/incidents", "/incident/", "gdsp")
	add(bizCueNotificationSend, "/notify", "/notification", "/push/send", "/sms/send", "/email/send", "/mail/send", "/message/send", "/im/v1/messages", "/contact", "/subscribe")
	add(bizCueBookingReserve, "/booking", "/reserve", "/reservation", "/appointment", "/viewing-request", "/schedule/slot", "outpatient", "yygh")

	// Expanded vertical & OpenAPI path morphemes (47..87)
	add(bizCueStripeIssuing, "/issuing/", "cardholders", "/cards/", "/card/bind/verify")
	add(bizCueStripeTerminal, "/terminal/", "readers", "collect_payment_method")
	add(bizCueStripePaymentIntent, "/payment_intents", "/setup_intents", "/payment_links", "/charges")
	add(bizCueStripePayoutDispute, "/payouts", "/transfers", "/topups", "/balance_transactions")
	add(bizCueStripeTaxBilling, "/tax/", "/billing/", "/credit_notes", "/tax_rates", "/tax_ids")
	add(bizCueISO20022Wire, "pain.001", "pain.002", "pacs.008", "pacs.004", "camt.053", "semt.017", "cstmrcdttrf", "cstmrpmtsts", "pmtrtr", "sepa-credit", "swift")
	add(bizCueLedgerAccounting, "/ledger", "/journal", "/gl-entries", "/subledger", "/transactions/txn")
	add(bizCuePayrollHR, "/payroll", "/earning-records", "/salary", "gzdisburse", "/compensation")

	add(bizCueOAuthOIDCSAML, "/oauth2/authorize", "/oauth/authorize", "/auth/callback", "/oidc/", "/saml/", "/.well-known/openid")
	add(bizCueWebAuthnPasskey, "/webauthn", "/passkey", "/fido2", "/assertion")
	add(bizCueOrgIAMProject, "/organization/external_keys", "/organization/admin_api_keys", "/organization/service_accounts", "/organization/workload_identity", "/organization/groups", "/organization/members", "/organization/invites", "/organization/projects", "/organization/users", "/organization/roles", "/organization/certificates", "api_key_settings", "federation_rules")
	add(bizCueSessionGrantRev, "/oauth2/grants", "/oauth/grants", "/oauth2/sessions/", "/oauth/sessions/")

	add(bizCueOscarCatalogue, "/catalogue/", "/products/", "/categories/", "/offers/", "/ranges/")
	add(bizCueOscarBasket, "/baskets/", "/wishlists/", "/vouchers/", "/shipping-methods")
	add(bizCueWMSInventory, "/inventory", "/warehouses", "/warehouse", "/stocks/", "/cycle-counts", "/locations/", "/wms/")
	add(bizCueShippingAddr, "shippingservice", "addressservice", "postaladdress", "normalizeaddress", "/addresses", "shipping-address", "inbound-address")
	add(bizCueOrderReturn, "/returns/", "/cancellations", "/refund-requests")

	add(bizCueOpenAIResponses, "/v1/responses", "/api/responses", "/responses/", "input_items", "output_items")
	add(bizCueOpenAIFineTune, "/fine_tuning/", "/checkpoints")
	add(bizCueOpenAIEvals, "/evals/", "/runs/")
	add(bizCueOpenAIVectorRAG, "/vector_stores/", "file_batches")
	add(bizCueOpenAIAudioImage, "/audio/", "/speech", "/transcriptions", "/translations", "/images/generations", "/moderations")
	add(bizCueMCPAgentFlow, "/threads/", "/assistants/", "history_stores", "/environments/")

	add(bizCueFHIRClinical, "/clinical/", "/ehr/", "/patients/", "/patient/", "/encounters", "encounterservice", "/hl7/", "/fhir/", "diagnosticreport", "/observations", "medical_his")
	add(bizCueFHIRMedication, "/prescriptions", "medicationrequest", "medicationdispense", "/pharmacy")
	add(bizCueFHIRAppointment, "/fhir/r4/appointment", "/appointments/", "/schedules/")
	add(bizCueCLMContract, "/clm/", "clausetemplate", "/contracts/", "/provenance/")
	add(bizCueOAApproval, "/open-apis/approval", "/approval/v4", "/instances/approve", "/hr/employees", "/employees/search", "listoperations")

	add(bizCueK8sClusterDeploy, "/kubernetes/", "/deployments/", "/rollout", "/rollback", "/applications/", "/applicationsets/", "/releases/", "/deploy", "/clusters/", "/namespaces/", "/pods/")
	add(bizCueCICDRunnerPipe, "/pipelines/", "/actions/runners", "cicd", "pipeline", "/builds/")
	add(bizCueSchemaIDLReg, "schemaevolution", "resourcecatalog", "idlcatalog", "getapispec", "checkcompatibility", "/schemas/")
	add(bizCueSpringORMConfig, "webdav", "plist", "hibernate", "beans", "mybatis", "quartz")
	add(bizCuePromOTelMetrics, "/prometheus", "/promql", "/query_range", "sloaggregator", "bucketpercentile", "/frequency/events", "devicegroup")
	add(bizCueAuditSIEMLog, "/audits", "/audit?", "auditlog", "audittrail", "exportauditlogs", "/silences/")
	add(bizCueCloudFinOpsCost, "/cost-explorer", "/tenancies", "finops", "spend_alerts")

	add(bizCueBILakehouseChart, "/charts/", "/cubes/", "/dashboards/", "/bi/", "/bi-artifacts/", "/chart/data", "/datasets/")
	add(bizCueS3MultipartBlob, "/uploads/", "/buckets/", "/presign")
	add(bizCueCMSDocsWiki, "/wiki/", "/cms/", "/docs/", "/glossary/", "/bookmarks/", "/articles/")
	add(bizCueCommunityThread, "threaddetail", "creatorsearch", "/boards", "/threads/list")
	add(bizCueNonBizHarness, "/conformance/", "/relay", "negative_cl_", "dup_content_length", "/sockjs-node/", "/@vite/", "/__webpack_hmr", "/webpack-dev-server", "/robots.txt", "/sitemap.xml", "apple-app-site-association", "assetlinks.json", "security.txt", "/wp-config", ".php.bak", "/script_rule", "/api/fetch", "/api/fp", "/neg81_", "/dup81_", "/api/v4/neg", "/api/v4/dup", "/backup_db_", "/sync/pulse_", "/pixel/sync_", "ai-diag-", "/@fs/", "/@id/", "/.env", "/.git", "/.claude", "/.cursor", "/.codex", "/.aider", "/.kiro", "/.roo", "/.zed", "/.continue", "/.opencode", "/.junie", "/.cline", "/_next/image", ".tsx", ".crstest", "crs-plugin", "/post/serialize", "/get/serialize", "/testing/")

	m, err := ragel.CompileLiteralMask(specs)
	if err != nil {
		panic(err)
	}
	return m
}()

// bizKeyLiteralMask (128-bit) serves both single-pass parameter/JSON key
// morpheme extraction and HTTPProfile.WithBizKeyAliases canonical target lookup.
var bizKeyLiteralMask = func() *ragel.LiteralMask {
	var specs []ragel.LiteralBit
	add := func(bit int, words ...string) {
		for _, w := range words {
			specs = append(specs, ragel.LiteralBit{Bit: bit, Text: w})
		}
	}
	add(bizCueAmount, "amount", "total_fee", "total_amount", "pay_amount", "cent_amount", "price", "currency", "money", "txnamt", "totamt", "payamt", "totfee", "zfje", "amount_minor")
	add(bizCueRefund, "refund_amount", "refund_fee", "refundfee", "refund_reason", "refund_id", "out_refund_no", "refund_no", "rfndamt", "rfndfee", "rfndrsn", "mchrfndno", "tkreason", "rtrid", "orgnltxref", "rtrrsninf", "rtrdintr")
	add(bizCueWithdraw, "withdraw_amount", "payee", "beneficiary", "iban", "swift_code", "routing_number", "payout_id", "transfer_amount", "earningbatch", "allocationpercent", "salary", "wdamt", "xferamt", "payeeacct", "cdtragt", "dbtragt", "bankacct", "grphdr", "pmtinf", "cdttrftxinf", "instdamt", "reqdexctndt", "dbtracct", "cdtracct", "endtoendid", "bicfi", "nboftxs", "ctrlsum")
	add(bizCueTradeNo, "out_trade_no", "trade_no", "transaction_id", "txn_id", "payment_intent", "merchant_id", "mch_id", "appid", "mchordno", "chnltxnno", "txnseqid", "ddbh", "paychannel")
	add(bizCueCallback, "trade_status", "notify_id", "notify_type", "notify_time", "buyer_pay_amount", "receipt_amount")
	add(bizCueCardBind, "card_no", "card_number", "bank_card", "cvv", "cvc", "expiry", "expmonth", "expyear", "holdername", "holder_name", "id_no", "cardholder", "account_sequence", "acctpanno", "panno", "bkcardno")
	add(bizCueBill, "bill_date", "bill_type", "ledger_id", "statement_id", "available_balance", "buyingpower", "maintenancemargin", "include_pnl", "includepnl", "amount_min", "amount_max", "amount_cents", "tax_year", "withholding", "bktxcd", "ntry", "acctsvcrref", "rptgseq")
	add(bizCueInvoice, "invoice_no", "invoice_amount", "invoice_type", "fapiao", "fptype", "taxpayer_id", "tax_rate", "tax_amount", "invno", "invamt", "taxidno", "fpje", "nsrsbh")
	add(bizCueTradeOrder, "min_fill_ratio", "limit_price", "stop_price", "order_qty", "ticker", "symbol", "orderbook_id", "fill_price", "execution_type", "lmtpx", "ordqty", "minfillrt", "timeinforce", "clientorderid", "newclientorderid", "leverage")
	add(bizCueSubAutodebit, "mandate_token", "mandate_id", "auto_debit", "plan_id", "billing_cycle", "subscription_id")
	add(bizCueSign, "sign", "signature", "sign_type", "nonce_str")

	add(bizCueCredential, "password", "passwd", "pwd", "passcode", "pin_code", "loginpwd", "origpwd", "newloginpwd", "usrpass")
	add(bizCueLogin, "username", "login_id", "remember_me", "max_age_seconds", "auth_time", "usracct", "js_code")
	add(bizCueRegister, "invite_code", "confirm_password", "referral_code", "agree_terms", "display_name")
	add(bizCuePwdReset, "old_password", "new_password", "reset_token")
	add(bizCueMFAOTP, "otp", "sms_code", "verify_code", "verification_code", "totp_code", "mfa_code", "captcha", "smsvfycd", "vfycode")
	add(bizCueToken, "grant_type", "refresh_token", "client_secret", "code_verifier", "access_token", "id_token", "rfrshtok", "acctok", "subject_token")
	add(bizCuePrivilege, "role_id", "permissions", "privilege", "is_admin", "policy_arn", "group_ids", "role_ids", "effect")
	add(bizCueLogout, "token_type_hint", "revoke_token", "logout_token", "all_devices", "grant_owner_uid", "session_count", "max_ttl")

	add(bizCueSKUQty, "sku_id", "product_id", "item_id", "goods_id", "quantity", "qty", "line_items", "skuno", "prodno", "buyqty", "spmc")
	add(bizCueCart, "cart_id", "cartid", "basket_id", "quotenumber", "quote_id", "includetax")
	add(bizCueOrder, "order_id", "orderid", "order_no", "order_sn", "order_status", "ordno", "origorderno")
	add(bizCueCheckout, "shipping_fee", "payment_method", "delivery_time", "points")
	add(bizCueCoupon, "coupon_id", "coupon_code", "promo_code", "voucher_id", "discount_code", "activity_id")
	add(bizCueLogistics, "shipping_address", "receiver_phone", "consignee", "tracking_no", "waybill", "zipcode", "postal_code", "weight_kg", "weightkg", "stockstate", "fillrate", "facilityid", "batch_uuid", "shipment_id", "shipmentid", "warehousebin", "warehouse_code", "wave_no", "recvaddr", "recvmobile", "waybillno", "kcamt")

	add(bizCueProfile, "nickname", "avatar_url", "bio", "birthday", "gender", "imsi", "subjectid")
	add(bizCueKYC, "id_card", "idcard", "cert_no", "passport_no", "business_license", "face_token", "real_name", "certidno", "custrealnm", "face_liveness", "passport_mrz", "khxm", "sfzh", "sjhm")
	add(bizCuePIIField, "ssn", "social_security", "mobile", "phone_number", "id_number")

	add(bizCueAIPromptKey, "system_prompt", "max_tokens", "max_output_tokens", "temperature", "top_p", "response_format", "chatmsgs", "sysinstruct", "maxouttoks", "instructions")
	add(bizCueAIChat, "prompt", "completion", "stop_sequences", "stream_options", "messages")
	add(bizCueAIEmbed, "embedding", "top_k", "top_n", "documents", "collection_name", "collectionname", "annsfield", "knowledge_base_id", "rerank", "vector_store_id")
	add(bizCueAITool, "tools", "tool_choice", "tool_calls", "function_call", "mcp_session")

	add(bizCueExport, "export_format", "export_fields", "output_format", "limit_rows", "row_limit", "csv_delimiter", "export_mode", "query_dsl", "result_format", "expfmt", "outfmt", "maxrows")
	add(bizCueUpload, "upload_id", "uploadid", "part_number", "chunk_index", "multipart_upload", "attachment_type", "uploaded_at", "file_size", "bucket")
	add(bizCueDownload, "file_id", "artifact_id", "download_token", "blob_id", "object_key", "x-amz-signature", "x-amz-expires", "x-amz-credential", "x-amz-algorithm", "response-content-disposition")
	add(bizCueSearch, "keyword", "keywords", "search_text", "sort_by", "filter_by", "creatorsearch", "srchtxt", "rubric_id", "topic")
	add(bizCuePublish, "article_body", "comment_text", "parent_comment_id", "markdown_body", "body_markup", "edited_at", "artcontent")
	add(bizCueConfig, "config_key", "config_value", "feature_flags", "prune_policy", "rate_limit", "registry_url", "xmlns:beans", "hibernate-mapping", "dubbo:service", "payloadtype", "env_template", "workspace_id", "rollout_percent", "retention_id", "eval_mode", "rule_text", "dataid", "dryrun")
	add(bizCueAdmin, "rollout_action", "cluster_uuid", "cpu_limit", "build_number", "manifest", "pipeline_id", "namespace", "runner_token", "duration_hours")
	add(bizCueHealth, "promql", "step_seconds", "timeseries", "metric_name", "min_duration_ms", "scrape_interval")
	add(bizCueRPCGateway, "soap:body", "soapenv:body", "rss version", "<feed")

	add(bizCueTicketApproval, "ticket_id", "approval_id", "approve_status", "approver", "workorder_id", "escalation", "sla_deadline", "severity_level", "requester_id", "satisfaction_rating", "tktno", "aprvinstid", "aprvsts")
	add(bizCueNotificationSend, "template_code", "template_id", "receivers", "recipient_list", "push_token", "sms_sign_name", "notification_channel")
	add(bizCueBookingReserve, "appointment_time", "slot_id", "doctor_id", "patient_id", "encounter_id", "diagnosis_code", "room_type", "check_in_date", "appttime", "patno", "docno")

	// Extended key clusters (47..87)
	add(bizCueWebAuthnPasskey, "authenticatordata", "clientdatajson", "attestationobject", "credentialid")
	add(bizCueFHIRClinical, "resourcetype", "clinicalstatus", "verificationstatus", "subject_path")
	add(bizCueFHIRMedication, "dosageinstruction", "medicationcodeableconcept", "dispenserequest")
	add(bizCueCLMContract, "clause_id", "contract_id", "signatory")
	add(bizCueLedgerAccounting, "debit_account", "credit_account", "journal_id", "fiscal_period")
	add(bizCuePayrollHR, "salarytotal", "net_pay", "gross_pay", "employee_id")
	add(bizCueGenericPagination, "page_size", "starting_after", "ending_before", "expand", "cursor", "offset", "limit", "locale")
	add(bizCueNonBizHarness, "negative_cl", "dup_content_length", "__proto__")

	m, err := ragel.CompileLiteralMask(specs)
	if err != nil {
		panic(err)
	}
	return m
}()

// bizDispatchHostMask64 (64-bit) covers RPC dispatch values, RPC operation
// headers, GraphQL root operation names, and microservice Host authority tokens.
var bizDispatchHostMask64 = func() *ragel.LiteralMask {
	var specs []ragel.LiteralBit
	add := func(bit int, words ...string) {
		if bit >= 64 {
			return
		}
		for _, w := range words {
			specs = append(specs, ragel.LiteralBit{Bit: bit, Text: w})
		}
	}
	add(bizCuePay, "pay_create", "paycreate", "precreate", "unifiedorder", "payment_intent", "paymentintent", "trade.pay", "trade.create", "trade.page.pay", "alipay.trade.app.pay")
	add(bizCueRefund, "refund", "chargeback", "reversal", "trade.refund", "pacs.004")
	add(bizCueWithdraw, "withdraw", "payout", "transfer", "trans.uni.transfer", "remit", "cashout", "payroll", "disburse", "payout.transfer", "pain.001", "pacs.008", "zijin_zhuanchu")
	add(bizCueCallback, "payment.succeeded", "trade_status_sync", "pay_notify", "charge.succeeded", "transaction.success")
	add(bizCueCardBind, "bind_card", "card_bind", "bindcard", "card_verify", "verifycard", "card.verify", "setup_intent", "fund.auth", "voucher.create")
	add(bizCueBill, "bill.download", "bill_query", "query_balance", "account.log", "statement", "getledger", "ledgerbalance", "camt.053", "semt.017", "marginposition", "revenueforecast")
	add(bizCueInvoice, "issue_invoice", "issueinvoice", "create_invoice", "fapiao", "invoice.issue", "invoiceservice")
	add(bizCueTradeOrder, "place_trade", "trade_order", "submit_trade", "execute_order", "orderbook", "buy_stock", "sell_stock", "order.place", "spot.order", "sese.023", "sese.024")
	add(bizCueSubAutodebit, "create_subscription", "subscription_autodebit", "auto_debit", "sign_mandate", "pap.contract")

	add(bizCueLogin, "login", "login_sso", "signin", "authenticate", "sso", "webauthn", "passkey")
	add(bizCueRegister, "register", "signup", "create_account", "createaccount")
	add(bizCuePwdReset, "reset_password", "password_reset", "resetpassword", "change_password", "changepassword", "forgot_password", "forgotpassword")
	add(bizCueMFAOTP, "send_sms", "sendsms", "send_otp", "sendotp", "verify_otp", "verifyotp", "verifytotp", "verify_code", "mfa", "mfa_otp")
	add(bizCueToken, "refresh_token", "token_exchange", "authorization_code", "client_credentials", "exchange_token", "jwt-bearer")
	add(bizCuePrivilege, "grant_role", "grantrole", "privilege_manage", "assign_role", "assignrole", "update_permission", "check_access", "getauthpolicy", "query_member", "workspacemember")
	add(bizCueLogout, "logout", "logout_revoke", "signout", "revoke_token", "invalidate_session")

	add(bizCueCart, "add_to_cart", "addtocart", "update_cart", "cart_quote", "cartquote", "cartestimate")
	add(bizCueOrder, "query_order", "order_query", "get_order", "getorder", "order_detail", "list_orders", "listorders", "orderservice", "inventorysearch")
	add(bizCueCheckout, "create_order", "order_checkout", "createorder", "submit_order", "submitorder", "checkout", "place_order", "placeorder", "spend_points")
	add(bizCueCoupon, "claim_coupon", "coupon_promo", "redeem_coupon", "apply_promo", "seckill")
	add(bizCueLogistics, "update_shipment", "shipping_logistics", "shippingaddress", "updateshipping", "freightroute", "query_waybill", "update_inventory", "warehouselock", "wms.wave", "cyclecount")

	add(bizCueProfile, "get_profile", "profile_read", "getprofile", "update_profile", "profile_update", "updateprofile", "profileupdate", "query_account", "customerprofile", "userprofile")
	add(bizCueKYC, "kyc_verify", "kyc.verify", "verifykyc", "kycstatus", "realname_auth", "id_verify", "ocr_idcard")

	add(bizCueAIChat, "chat.completion", "chat_completion", "chatcompletion", "generate_content", "response.create")
	add(bizCueAIEmbed, "embedding_rag", "embed_documents", "vector_search", "vectorsearch", "text-embedding-3", "rerank", "knowledgesearch")
	add(bizCueAITool, "tools/call", "prompts/get", "resources/read", "agent_tool_call", "plctelemetry")

	add(bizCueUpload, "file_upload", "init_multipart", "complete_upload", "createupload", "rename_upload", "up_9", "uploadchunk")
	add(bizCueDownload, "file_download", "get_object", "getobject", "presign.get")
	add(bizCueExport, "export", "bulk_download", "dump_report", "bulk_export", "chart.data", "query.export", "dashboard", "fetchbffdashboard", "complianceposture")

	add(bizCueSearch, "search_query", "search.query", "searchcatalog", "productsearch", "products", "searchmessagetypes", "creatorsearch", "threaddetail", "enterprise edition", "searchlocalizedcontent")
	add(bizCuePublish, "content_publish", "create_post", "createpost", "publish_article", "quarterly technical summary")

	add(bizCueAdmin, "admin_control", "deleteoperation", "listoperations", "acknowledgeviolation", "canary_promote", "firmwarerelease", "artifactsbom", "rollback", "rollout", "terraform.")
	add(bizCueConfig, "config_update", "syncapplication", "syncapp", "typeregistry", "checkcompatibility", "getapispec", "rate_limit.global", "nacos.config", "createrelease")
	add(bizCueHealth, "health_metrics", "querybucketpercentile", "devicegroup", "ingestmetrics", "ingesttraces", "otlp.metrics", "prom.query", "query_range", "http_requests_total", "rate(")

	add(bizCueWebhook, "webhook.notify", "webhook_notify")
	add(bizCueRPCGateway, "__schema", "__type", "introspectionquery", "rpc.invoke")

	add(bizCueTicketApproval, "create_ticket", "createticket", "approve_request", "approverequest", "submit_approval", "reject_approval", "escalate_ticket", "ticket_approval", "clausetemplate")
	add(bizCueNotificationSend, "send_notification", "send_push", "send_email", "send_template_msg", "notification_send")
	add(bizCueBookingReserve, "book_appointment", "bookappointment", "create_booking", "reserve_slot", "booking_reserve", "viewingrequest", "medical_his")

	m, err := ragel.CompileLiteralMask(specs)
	if err != nil {
		panic(err)
	}
	return m
}()

// bizRespMask64 (64-bit) covers HTTP response JSON keys & confirmation schemas.
var bizRespMask64 = func() *ragel.LiteralMask {
	var specs []ragel.LiteralBit
	add := func(bit int, words ...string) {
		if bit >= 64 {
			return
		}
		for _, w := range words {
			specs = append(specs, ragel.LiteralBit{Bit: bit, Text: w})
		}
	}
	add(bizCuePay, "prepay_id", "pay_url", "code_url", "qr_code", "pay_sign", "client_secret")
	add(bizCueRefund, "refund_status", "refund_recv_accout", "refund_channel", "refund_id")
	add(bizCueWithdraw, "payout_status", "remittance_id", "settlement_date")
	add(bizCueBill, "available_balance", "ledger_entries", "closing_balance")
	add(bizCueInvoice, "invoice_pdf", "fapiao_url", "invoice_code")
	add(bizCueTradeOrder, "filled_qty", "avg_fill_price", "orderbook_seq")
	add(bizCueSubAutodebit, "current_period_end", "mandate_status")
	add(bizCueLogin, "session_token", "last_login_at", "authenticated")
	add(bizCueToken, "expires_in", "token_type", "access_token", "refresh_token")
	add(bizCuePrivilege, "effective_permissions", "policy_version", "assigned_roles")
	add(bizCueOrder, "order_sn", "order_amount", "fulfillment_status", "order_items")
	add(bizCueCart, "subtotal_amount", "cart_items", "quote_expiry")
	add(bizCueLogistics, "tracking_events", "estimated_delivery", "stock_available")
	add(bizCueProfile, "member_tier", "account_created_at", "profile_avatar")
	add(bizCueKYC, "kyc_status", "verification_level", "id_verified")
	add(bizCueAIChat, "choices", "finish_reason", "prompt_tokens", "completion_tokens", "output_tokens")
	add(bizCueAIEmbed, "embedding", "similarity_score")
	add(bizCueAITool, "tool_calls", "tool_result")
	add(bizCueExport, "download_url", "row_count", "export_job_id")
	add(bizCueUpload, "upload_id", "etag", "object_key")
	add(bizCueSearch, "total_hits", "facets", "next_page_token")
	add(bizCuePublish, "post_id", "published_at", "comment_id")
	add(bizCueHealth, "uptime_seconds", "openapi", "scrape_duration")
	add(bizCueConfig, "config_version", "applied_at")
	add(bizCueTicketApproval, "ticket_status", "approval_state", "sla_remaining")
	add(bizCueBookingReserve, "confirmation_code", "appointment_id", "encounter_status")

	m, err := ragel.CompileLiteralMask(specs)
	if err != nil {
		panic(err)
	}
	return m
}()

func matchFoldLiteralMask128(m *ragel.LiteralMask, raw []byte, decodePct bool) (uint64, uint64) {
	n := len(raw)
	if n == 0 {
		return 0, 0
	}
	needFold := false
	for i := 0; i < n; i++ {
		c := raw[i]
		if (c >= 'A' && c <= 'Z') || (decodePct && c == '%') {
			needFold = true
			break
		}
	}
	if !needFold {
		return m.Matches(raw)
	}
	var state uint16
	var accLo, accHi uint64
	for i := 0; i < n; i++ {
		c := raw[i]
		if decodePct && c == '%' && i+2 < n {
			if h1, ok1 := dlpHexNibble(raw[i+1]); ok1 {
				if h2, ok2 := dlpHexNibble(raw[i+2]); ok2 {
					c = (h1 << 4) | h2
					i += 2
				}
			}
		}
		if c >= 'A' && c <= 'Z' {
			c |= 0x20
		}
		var l, h uint64
		state, l, h = m.Step(state, c)
		accLo |= l
		accHi |= h
	}
	return accLo, accHi
}

func matchFoldLiteralMask(m *ragel.LiteralMask, raw []byte, decodePct bool) uint64 {
	lo, _ := matchFoldLiteralMask128(m, raw, decodePct)
	return lo
}

// ==================== Zero-Allocation Single-Pass Subword Feature Hashing ====================

const fnvOffset32 = 2166136261
const fnvPrime32 = 16777619

func isStopOrVersionToken(h uint32, length int) bool {
	if length < 3 || length > 28 {
		return true
	}
	// Skip pure noise tokens ("api", "http", "https", "com", "org", "net", "example", "www", "app")
	switch h {
	case 0x9b5a55ca, // "api"
		0x489a3846, // "com"
		0x7c8d39c5, // "www"
		0x96f45526: // "app"
		return true
	}
	return false
}

func observePathTokenHashes(v *HTTPBizVector, pathBytes []byte) (segDepth int, hasEntityID bool, hasVerPrefix bool, leadSegHash uint32) {
	n := min(len(pathBytes), 192)
	segH := uint32(fnvOffset32)
	segAlpha, segDigits, segHex, segLen := 0, 0, 0, 0

	swH := uint32(fnvOffset32)
	swLen := 0
	swCamel := false
	lowerRun := 0

	flushSubword := func() {
		minL := 3
		if swCamel {
			minL = 2
		}
		if swLen >= minL && swLen <= 22 && !isStopOrVersionToken(swH, swLen) {
			v.Set(1472 + int(swH%768))
		}
		swH = fnvOffset32
		swLen = 0
		swCamel = false
	}
	var prevSegH uint32
	flushSeg := func() {
		if segLen > 0 {
			segDepth++
			if segLen == 2 && segAlpha == 1 && segDigits == 1 {
				hasVerPrefix = true // /v1, /v2, /v3
			} else if (segDigits == segLen && segLen >= 2) || (segHex == segLen && segLen >= 8) || (segDigits >= 4 && segLen >= 10) {
				hasEntityID = true
			} else if segAlpha >= 2 && segLen <= 28 && !isStopOrVersionToken(segH, segLen) {
				if leadSegHash == 0 && segH != 0x050c5d7e { // skip "open-apis" / empty
					leadSegHash = segH
					v.Set(448 + int(segH&255))
				}
				v.Set(704 + int(segH%768))
				if prevSegH != 0 {
					bg := (prevSegH * 2246822519) ^ (segH * 3266489917)
					bg ^= bg >> 15
					v.Set(4608 + int(bg%768))
				}
				prevSegH = segH
			}
		}
		segH = fnvOffset32
		segAlpha, segDigits, segHex, segLen = 0, 0, 0, 0
		lowerRun = 0
	}

	start := 0
	if sliceHasPrefixASCII(pathBytes, "http://") || sliceHasPrefixASCII(pathBytes, "https://") {
		if idx := findByte(pathBytes[8:], '/'); idx >= 0 {
			start = 8 + idx
		}
	}
	if sliceHasPrefixASCII(pathBytes[start:], "/admin/api/") {
		hasVerPrefix = true
		start += 6 // skip "/admin" BFF prefix so "/api/..." determines leadSegHash!
	} else if sliceHasPrefixASCII(pathBytes[start:], "/internal/") &&
		(len(pathBytes)-start >= 18 && (eqFoldASCII(pathBytes[len(pathBytes)-9:], "/dispatch") || eqFoldASCII(pathBytes[len(pathBytes)-7:], "/invoke"))) {
		hasVerPrefix = true
		start += 9 // skip "/internal" RPC router prefix on "/internal/v3/dispatch"
	}
	if sliceHasPrefixASCII(pathBytes[start:], "/api/") || sliceHasPrefixASCII(pathBytes[start:], "/open-apis/") {
		hasVerPrefix = true
	}

	for i := start; i < n; i++ {
		c := pathBytes[i]
		if c == '?' || c == '#' {
			break
		}
		if c == '%' && i+2 < n {
			if h1, ok1 := dlpHexNibble(pathBytes[i+1]); ok1 {
				if h2, ok2 := dlpHexNibble(pathBytes[i+2]); ok2 {
					c = (h1 << 4) | h2
					i += 2
				}
			}
		}
		if c == '/' {
			flushSubword()
			flushSeg()
			continue
		}
		isUpper := c >= 'A' && c <= 'Z'
		isLow := c >= 'a' && c <= 'z'
		isDig := c >= '0' && c <= '9'
		lc := c
		if isUpper {
			lc = c | 0x20
		}
		segLen++
		segH = (segH ^ uint32(lc)) * fnvPrime32
		if isUpper || isLow {
			segAlpha++
			if lc >= 'a' && lc <= 'f' {
				segHex++
			}
		} else if isDig {
			segDigits++
			segHex++
		} else if c == '-' {
			segHex++
		}

		// Subword boundary on separator or genuine camelCase transition (require >=2 consecutive lowercase chars so alternating-case smuggling never shatters words!)
		if c == '_' || c == '-' || c == '.' || c == ':' {
			flushSubword()
			lowerRun = 0
			continue
		}
		if isUpper && lowerRun >= 2 {
			flushSubword()
			swCamel = true
		}
		if isUpper || isLow {
			swH = (swH ^ uint32(lc)) * fnvPrime32
			swLen++
			if isLow {
				lowerRun++
			} else {
				lowerRun = 0
			}
		} else {
			flushSubword()
			lowerRun = 0
		}
	}
	flushSubword()
	flushSeg()
	return segDepth, hasEntityID, hasVerPrefix, leadSegHash
}

func observeKeyTokenHashes(v *HTTPBizVector, raw []byte, decodePct bool) uint32 {
	n := min(len(raw), 56)
	if n < 2 {
		return 0
	}
	fullH := uint32(fnvOffset32 ^ 0x55)
	fullAlpha := 0
	swH := uint32(fnvOffset32 ^ 0xaa)
	swLen := 0
	swCamel := false
	lowerRun := 0
	hasSep := false
	for i := 0; i < n; i++ {
		if raw[i] == '_' || raw[i] == '-' || raw[i] == '.' {
			hasSep = true
			break
		}
	}

	flushSW := func() {
		minL := 3
		if swCamel {
			minL = 2
		}
		if swLen >= minL && swLen <= 20 {
			v.Set(2240 + int(swH%768))
		}
		swH = fnvOffset32 ^ 0xaa
		swLen = 0
		swCamel = false
	}

	for i := 0; i < n; i++ {
		c := raw[i]
		if c == '"' || c == '\'' {
			continue
		}
		if decodePct && c == '%' && i+2 < n {
			if h1, ok1 := dlpHexNibble(raw[i+1]); ok1 {
				if h2, ok2 := dlpHexNibble(raw[i+2]); ok2 {
					c = (h1 << 4) | h2
					i += 2
				}
			}
		}
		isUpper := c >= 'A' && c <= 'Z'
		isLow := c >= 'a' && c <= 'z'
		lc := c
		if isUpper {
			lc = c | 0x20
		}
		fullH = (fullH ^ uint32(lc)) * fnvPrime32
		if isUpper || isLow {
			fullAlpha++
		}
		if c == '_' || c == '-' || c == '.' || c == '[' || c == ']' {
			flushSW()
			lowerRun = 0
			continue
		}
		if !hasSep && isUpper && lowerRun >= 2 {
			flushSW()
			swCamel = true
		}
		if isUpper || isLow {
			swH = (swH ^ uint32(lc)) * fnvPrime32
			swLen++
			if isLow {
				lowerRun++
			} else {
				lowerRun = 0
			}
		} else {
			flushSW()
			lowerRun = 0
		}
	}
	flushSW()
	if fullAlpha >= 2 {
		v.Set(2240 + int(fullH%768))
		return fullH
	}
	return 0
}

func isGenericHostOrStopToken(tok []byte) bool {
	n := len(tok)
	if n < 3 || n > 28 {
		return true
	}
	switch n {
	case 3:
		return eqFoldASCII(tok, "api") || eqFoldASCII(tok, "app") || eqFoldASCII(tok, "www") ||
			eqFoldASCII(tok, "web") || eqFoldASCII(tok, "com") || eqFoldASCII(tok, "org") ||
			eqFoldASCII(tok, "net") || eqFoldASCII(tok, "dev") || eqFoldASCII(tok, "top") ||
			eqFoldASCII(tok, "biz") || eqFoldASCII(tok, "bff") || eqFoldASCII(tok, "rpc") ||
			eqFoldASCII(tok, "svc") || eqFoldASCII(tok, "hub") || eqFoldASCII(tok, "gql")
	case 4:
		return eqFoldASCII(tok, "http") || eqFoldASCII(tok, "test") || eqFoldASCII(tok, "demo") ||
			eqFoldASCII(tok, "corp") || eqFoldASCII(tok, "core") || eqFoldASCII(tok, "edge") ||
			eqFoldASCII(tok, "host") || eqFoldASCII(tok, "acme") || eqFoldASCII(tok, "sync") ||
			eqFoldASCII(tok, "prod")
	case 5:
		return eqFoldASCII(tok, "https") || eqFoldASCII(tok, "local") || eqFoldASCII(tok, "synth") ||
			eqFoldASCII(tok, "cloud") || eqFoldASCII(tok, "stage")
	case 6:
		return eqFoldASCII(tok, "portal") || eqFoldASCII(tok, "server") || eqFoldASCII(tok, "client") ||
			eqFoldASCII(tok, "target")
	case 7:
		return eqFoldASCII(tok, "example") || eqFoldASCII(tok, "service") || eqFoldASCII(tok, "gateway")
	case 8:
		return eqFoldASCII(tok, "internal") || eqFoldASCII(tok, "platform") || eqFoldASCII(tok, "fabrikam")
	case 9:
		return eqFoldASCII(tok, "northwind") || eqFoldASCII(tok, "localhost")
	case 10:
		return eqFoldASCII(tok, "enterprise")
	}
	return false
}

func observeAuxTokenHashes(v *HTTPBizVector, raw []byte, baseDim, width int, salt uint32, stopAtDot bool) uint32 {
	n := min(len(raw), 96)
	if n < 3 {
		return 0
	}
	swH := uint32(fnvOffset32) ^ salt
	swLen := 0
	swStart := 0
	var firstH uint32
	prevLower := false

	flushSW := func(endIdx int) {
		if swLen >= 3 && swLen <= 22 {
			shouldSkip := isStopOrVersionToken(swH, swLen)
			if !shouldSkip && stopAtDot && endIdx >= swStart && endIdx-swStart == swLen {
				shouldSkip = isGenericHostOrStopToken(raw[swStart:endIdx])
			}
			if !shouldSkip {
				if firstH == 0 {
					firstH = swH
				}
				v.Set(baseDim + int(swH%uint32(width)))
			}
		}
		swH = uint32(fnvOffset32) ^ salt
		swLen = 0
	}

	for i := 0; i < n; i++ {
		c := raw[i]
		if stopAtDot && (c == '.' || c == ':') {
			flushSW(i)
			if i+8 < n && sliceHasPrefixASCII(raw[i+1:], "example.") {
				break
			}
			prevLower = false
			continue
		}
		isUpper := c >= 'A' && c <= 'Z'
		isLow := c >= 'a' && c <= 'z'
		lc := c
		if isUpper {
			lc = c | 0x20
		}
		if c == '_' || c == '-' || c == '.' || c == '/' || c == ':' || c == ' ' || c == '{' || c == '(' {
			flushSW(i)
			prevLower = false
			continue
		}
		if isUpper && prevLower {
			flushSW(i)
		}
		if isUpper || isLow {
			if swLen == 0 {
				swStart = i
			}
			swH = (swH ^ uint32(lc)) * fnvPrime32
			swLen++
			prevLower = isLow
		} else {
			flushSW(i)
			prevLower = false
		}
	}
	flushSW(n)
	return firstH
}

// ==================== Application-Layer Encryption Compiled Masks ====================

const (
	encMetaJWEHeader = iota
	encMetaMIMEJose
	encMetaMIMEStandard
	encMetaMIMEMedia
	encMetaHdrGateway
	encMetaHdrNationalSM
	encMetaCECompressed
	encMetaCERFC8188
	encMetaKeyCipherCarrier
	encMetaKeyBizContent
	encMetaKeyCompanion
	encMetaKeyEncType
	encMetaKeyJWEField
	encMetaKeyNationalSM
	encMetaKeyWrapper
	encMetaKeyHashOrToken
	encMetaValAEADAlg
	encMetaValNationalSM
	encMetaSOAPEnvelope
)

var bizEncMetaMask = func() *ragel.LiteralMask {
	var specs []ragel.LiteralBit
	add := func(bit int, words ...string) {
		for _, w := range words {
			specs = append(specs, ragel.LiteralBit{Bit: bit, Text: w})
		}
	}
	add(encMetaJWEHeader, "\"enc\":", "\"enc\" :")
	add(encMetaMIMEJose, "application/jose")
	add(encMetaMIMEStandard, "application/pkcs7-mime", "application/x-pkcs7-mime", "application/pgp-encrypted", "application/cose")
	add(encMetaMIMEMedia, "image/", "video/", "audio/", "font/", "application/pdf", "application/zip", "application/gzip", "application/x-gzip", "application/zstd", "application/grpc")
	add(encMetaHdrGateway, "x-encrypt", "x-payload-encrypt", "x-content-encrypt", "x-response-encrypt", "x-body-cipher", "x-cipher", "x-crypto-alg", "x-crypto-mode", "x-content-security")
	add(encMetaHdrNationalSM, "x-sm2", "x-sm4")
	add(encMetaCECompressed, "gzip", "deflate", "zstd", "compress")
	add(encMetaCERFC8188, "aes128gcm", "aesgcm")

	add(encMetaKeyCipherCarrier, "ciphertext", "encrypt_data", "encrypted_data", "encrypted_payload", "encrypted_card", "encrypted_field", "enc_payload", "enc_card", "encdata", "enc_data", "cipher_data", "cipher_text")
	add(encMetaKeyBizContent, "biz_content")
	add(encMetaKeyCompanion, "encrypt_key", "encrypted_key", "enckey", "enc_key", "rsakey", "rsa_key", "aesiv", "aes_iv", "associated_data", "cipher_alg")
	add(encMetaKeyEncType, "encrypt_type")
	add(encMetaKeyJWEField, "encrypted_key", "protected")
	add(encMetaKeyNationalSM, "sm4cipher", "sm4_cipher", "sm2enckey", "sm2_key", "sm2key", "sm4iv", "sm4_iv")
	add(encMetaKeyWrapper, "payload", "data")
	add(encMetaKeyHashOrToken, "sha256", "sha512", "sha384", "sha1", "md5", "hash", "digest", "signature", "sign", "token", "cursor", "etag", "trace_id", "span_id")

	add(encMetaValAEADAlg, "aead_aes_", "aes-256-gcm", "aes-128-gcm", "aes-256-cbc", "aes-128-cbc", "chacha20-poly1305", "encrypt-resource", "rsa+aes")
	add(encMetaValNationalSM, "sm2_sm4", "sm4-cbc", "sm4-gcm", "sm4_cbc", "sm4_gcm")
	add(encMetaSOAPEnvelope, "soap:envelope", "soapenv:envelope", "soap-env:envelope")

	m, err := ragel.CompileLiteralMask(specs)
	if err != nil {
		panic(err)
	}
	return m
}()

const (
	encObservedJWE uint16 = 1 << iota
	encObservedJSONAEAD
	encObservedNationalSM
	encObservedGatewayHdr
	encObservedPGPPKCS7
	encObservedOpaqueCipher
)

// httpBizAccum accumulates the 6144-dimensional HTTPBizVector and single-pass
// application-layer encryption proofs in O(1) per field with zero heap allocations.
type httpBizAccum struct {
	vec                HTTPBizVector
	leadPathSegHash    uint32
	hostLeadHash       uint32
	firstKeyHash       uint32
	respStatus         uint16
	queryKeyTotal      uint16
	jsonKeyTotal       uint16
	hashedKeys         uint8
	verbMode           uint8 // 1=GET/HEAD, 2=POST, 3=PUT/PATCH, 4=DELETE
	modalities         HTTPBizModalities
	pendingDispatchPar int32
	pendingDispatchLoc uint8 // 1=query, 2=form/json, 3=graphql-query
	pendingBizHdr      uint8 // 1=RPC operation header
	sawGraphQLDomainOp bool
	sawGraphQLIntro    bool
	isStaticExt        bool
	isContentPath      bool

	// Single-pass application-layer encryption state
	encObserved            uint16
	encKeyMask             uint32
	pendingEncHdr          uint8 // 0=none, 1=gateway, 2=national_sm
	encTransportCompressed bool
	encMediaOrMultipart    bool
	encHasHighEntropyCarry bool
	encHasEncTypeAES       bool
	encHasJWEIVOrTag       bool
	opaqueWrapperCandidate bool
}

func (b *httpBizAccum) applyAliasTarget(as string) {
	if len(as) == 0 {
		return
	}
	raw := unsafe.Slice(unsafe.StringData(as), len(as))
	lo, hi := bizKeyLiteralMask.Matches(raw)
	if lo != 0 || hi != 0 {
		b.vec[3] |= lo
		b.vec[4] |= hi
		b.vec.Set(bizDimBodyKeyMorpheme)
	}
	if kh := observeKeyTokenHashes(&b.vec, raw, false); kh != 0 {
		b.firstKeyHash = kh
		if b.leadPathSegHash != 0 {
			pk := (b.leadPathSegHash * 2654435761) ^ (kh * 2246822519)
			pk ^= pk >> 15
			b.vec.Set(5376 + int(pk%512))
		}
	}
}

func hasStaticAssetExt(p []byte) bool {
	n := len(p)
	if n < 4 {
		return false
	}
	for i := 0; i < n; i++ {
		c := p[i]
		if c == 0 || c == '%' || c == ';' {
			return false
		}
		if c == '.' && i+1 < n && p[i+1] == '.' {
			return false
		}
	}
	dot := -1
	for i := n - 1; i >= 0 && i >= n-13; i-- {
		if p[i] == '/' {
			break
		}
		if p[i] == '.' {
			dot = i
			break
		}
	}
	if dot < 0 {
		return false
	}
	ext := p[dot+1:]
	switch len(ext) {
	case 2:
		return eqFoldASCII(ext, "js")
	case 3:
		return eqFoldASCII(ext, "css") || eqFoldASCII(ext, "mjs") || eqFoldASCII(ext, "map") ||
			eqFoldASCII(ext, "png") || eqFoldASCII(ext, "jpg") || eqFoldASCII(ext, "gif") ||
			eqFoldASCII(ext, "svg") || eqFoldASCII(ext, "ico") || eqFoldASCII(ext, "ttf") || eqFoldASCII(ext, "eot")
	case 4:
		return eqFoldASCII(ext, "jpeg") || eqFoldASCII(ext, "webp") || eqFoldASCII(ext, "woff")
	case 5:
		return eqFoldASCII(ext, "woff2")
	case 11:
		return eqFoldASCII(ext, "webmanifest")
	}
	return false
}

func hasContentArticlePrefix(p []byte) bool {
	if len(p) < 6 || p[0] != '/' {
		return false
	}
	return sliceHasPrefixASCII(p, "/blog/") || sliceHasPrefixASCII(p, "/articles/") ||
		sliceHasPrefixASCII(p, "/article/") || sliceHasPrefixASCII(p, "/wiki/") ||
		sliceHasPrefixASCII(p, "/docs/") || sliceHasPrefixASCII(p, "/help/articles") ||
		sliceHasPrefixASCII(p, "/forum/") || sliceHasPrefixASCII(p, "/cms/articles") ||
		sliceHasPrefixASCII(p, "/news/")
}

func isNonBizEchoOrProbeExactPath(p []byte) bool {
	if sliceHasPrefixASCII(p, "http://") || sliceHasPrefixASCII(p, "https://") {
		if idx := findByte(p[8:], '/'); idx >= 0 {
			p = p[8+idx:]
		}
	}
	if q := findByte(p, '?'); q >= 0 {
		p = p[:q]
	}
	if len(p) >= 6 && eqFoldASCII(p[len(p)-5:], "/echo") {
		return true
	}
	if len(p) >= 16 && (eqFoldASCII(p[len(p)-16:], "/assets/manifest") || eqFoldASCII(p, "/api/deserialize")) {
		return true
	}
	if len(p) >= 14 && len(p) <= 28 && sliceHasPrefixASCII(p, "/api/v1/") && eqFoldASCII(p[len(p)-6:], "-check") && findByte(p[8:], '/') < 0 {
		return true
	}
	switch len(p) {
	case 4:
		return eqFoldASCII(p, "/get") || eqFoldASCII(p, "/api")
	case 5:
		return eqFoldASCII(p, "/echo") || eqFoldASCII(p, "/post") || eqFoldASCII(p, "/api/")
	case 7:
		return eqFoldASCII(p, "/events")
	case 8:
		return eqFoldASCII(p, "/api/cmd") || eqFoldASCII(p, "/api/xml") || eqFoldASCII(p, "/api/log")
	case 9:
		return eqFoldASCII(p, "/api/view") || eqFoldASCII(p, "/api/data") || eqFoldASCII(p, "/anything") || eqFoldASCII(p, "/redirect")
	case 10:
		return eqFoldASCII(p, "/api/query") || eqFoldASCII(p, "/api/email")
	case 11:
		return eqFoldASCII(p, "/api/secret") || eqFoldASCII(p, "/api/submit")
	case 12:
		return eqFoldASCII(p, "/api/inspect") || eqFoldASCII(p, "/api/headers")
	case 13:
		return eqFoldASCII(p, "/api/resource")
	case 14:
		return eqFoldASCII(p, "/api/v1/submit")
	}
	return false
}

func isGRPCMethodPath(p []byte) bool {
	n := len(p)
	if n < 10 || p[0] != '/' {
		return false
	}
	slash := -1
	dots := 0
	for i := 1; i < n; i++ {
		c := p[i]
		if c == '/' {
			if slash >= 0 {
				return false
			}
			slash = i
			continue
		}
		if slash < 0 {
			if c == '.' {
				dots++
			} else if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
				return false
			}
		} else {
			if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
				return false
			}
		}
	}
	return slash >= 4 && slash+2 <= n && dots >= 1 && p[slash+1] >= 'A' && p[slash+1] <= 'Z'
}

func isBizDispatchKey(name string) uint8 {
	if len(name) >= 2 && name[0] == '"' && name[len(name)-1] == '"' {
		name = name[1 : len(name)-1]
	}
	n := len(name)
	if n < 2 || n > 24 {
		return 0
	}
	switch name[0] | 32 {
	case 'a':
		if eqFoldTrimJSONKey(name, "action") || eqFoldTrimJSONKey(name, "api") {
			return 2
		}
	case 'b':
		if eqFoldTrimJSONKey(name, "biz_type") || eqFoldTrimJSONKey(name, "biz_code") || eqFoldTrimJSONKey(name, "biz") {
			return 2
		}
	case 'c':
		if eqFoldTrimJSONKey(name, "cmd") || eqFoldTrimJSONKey(name, "command") {
			return 2
		}
	case 'e':
		if eqFoldTrimJSONKey(name, "event") || eqFoldTrimJSONKey(name, "event_type") {
			return 2
		}
	case 'm':
		if eqFoldTrimJSONKey(name, "method") || eqFoldTrimJSONKey(name, "msgdefidr") {
			return 2
		}
	case 'f':
		if eqFoldTrimJSONKey(name, "function") {
			return 2
		}
	case 'h':
		if eqFoldTrimJSONKey(name, "handler") {
			return 2
		}
	case 'r':
		if eqFoldTrimJSONKey(name, "route") || eqFoldTrimJSONKey(name, "rpc") {
			return 2
		}
	case 'o':
		if eqFoldTrimJSONKey(name, "op") || eqFoldTrimJSONKey(name, "operation") || eqFoldTrimJSONKey(name, "operationname") {
			return 2
		}
	case 'q':
		if eqFoldTrimJSONKey(name, "query") {
			return 3
		}
	case 's':
		if eqFoldTrimJSONKey(name, "service") || eqFoldTrimJSONKey(name, "scene") {
			return 2
		}
	case 't':
		if eqFoldTrimJSONKey(name, "trade_type") || eqFoldTrimJSONKey(name, "txn_type") || eqFoldTrimJSONKey(name, "type") {
			return 2
		}
	}
	return 0
}

func isNumericOrMoneyText(raw []byte) bool {
	n := len(raw)
	if n == 0 || n > 20 {
		return false
	}
	digits, dots := 0, 0
	i := 0
	if raw[0] == '-' || raw[0] == '+' {
		i = 1
	}
	for ; i < n; i++ {
		c := raw[i]
		if c >= '0' && c <= '9' {
			digits++
		} else if c == '.' && dots == 0 {
			dots++
		} else {
			return false
		}
	}
	return digits > 0
}

func (b *httpBizAccum) observeMethod(m plans.MethodClass, raw string) {
	if m != 0 || len(raw) > 0 {
		b.modalities |= BizModMethod
	}
	rb := unsafe.Slice(unsafe.StringData(raw), len(raw))
	switch {
	case eqFoldASCII(rb, "get"):
		b.vec.Set(bizDimMethodGET)
		b.vec.Set(bizDimIsReadVerb)
		b.verbMode = 1
	case eqFoldASCII(rb, "post"):
		b.vec.Set(bizDimMethodPOST)
		b.vec.Set(bizDimIsWriteVerb)
		b.verbMode = 2
	case eqFoldASCII(rb, "put"):
		b.vec.Set(bizDimMethodPUT)
		b.vec.Set(bizDimIsWriteVerb)
		b.verbMode = 3
	case eqFoldASCII(rb, "patch"):
		b.vec.Set(bizDimMethodPATCH)
		b.vec.Set(bizDimIsWriteVerb)
		b.verbMode = 3
	case eqFoldASCII(rb, "delete"):
		b.vec.Set(bizDimMethodDELETE)
		b.vec.Set(bizDimIsWriteVerb)
		b.verbMode = 4
	case eqFoldASCII(rb, "head"):
		b.vec.Set(bizDimMethodHEAD)
		b.vec.Set(bizDimIsReadVerb)
		b.verbMode = 1
	default:
		if len(rb) > 0 {
			b.vec.Set(bizDimMethodOPTIONS)
			if eqFoldASCII(rb, "options") || eqFoldASCII(rb, "propfind") || eqFoldASCII(rb, "connect") ||
				eqFoldASCII(rb, "pri") || eqFoldASCII(rb, "link") || eqFoldASCII(rb, "report") || eqFoldASCII(rb, "trace") {
				b.vec.Set(bizDimNonBizProbePath)
			}
		}
	}
}

func (b *httpBizAccum) observePath(pathBytes []byte) {
	if len(pathBytes) == 0 {
		return
	}
	b.modalities |= BizModPath
	if len(pathBytes) == 1 && (pathBytes[0] == '/' || pathBytes[0] == '*') {
		b.vec.Set(bizDimPathRoot)
		return
	}
	if hasStaticAssetExt(pathBytes) {
		b.isStaticExt = true
		b.vec.Set(bizDimPathStaticExt)
		b.vec.Set(64 + bizCueStatic)
		// Clean GET/HEAD frontend static asset bundle paths (e.g. `/_next/static/chunks/payment-refund.js`)
		// carry bundle filenames rather than API action paths; avoid polluting API path morphemes unless
		// path traversal / null-byte / write verb is present.
		if b.verbMode == 1 && findByte(pathBytes, '%') < 0 && findByte(pathBytes, ';') < 0 {
			_, hi := matchFoldLiteralMask128(bizPathMask128, pathBytes, false)
			if hi&(uint64(1)<<(bizCueNonBizHarness-64)) != 0 {
				b.vec.Set(bizDimNonBizProbePath)
			}
			b.vec.Set(bizDimPathDepth2)
			return
		}
	}
	if hasContentArticlePrefix(pathBytes) {
		b.isContentPath = true
		b.vec.Set(bizDimPathContentPrefix)
	}
	if isNonBizEchoOrProbeExactPath(pathBytes) {
		b.vec.Set(bizDimNonBizProbePath)
	}
	if isGRPCMethodPath(pathBytes) {
		b.vec.Set(bizDimPathGRPCShape)
		b.vec.Set(64 + bizCueRPCGateway)
	}
	maskPath := pathBytes
	if sliceHasPrefixASCII(maskPath, "http://") || sliceHasPrefixASCII(maskPath, "https://") {
		if idx := findByte(maskPath[8:], '/'); idx >= 0 {
			maskPath = maskPath[8+idx:]
		}
	}
	if sliceHasPrefixASCII(maskPath, "/admin/api/") {
		maskPath = maskPath[6:] // avoid Shopify BFF "/admin/api/..." polluting true "/admin" morpheme
	} else if sliceHasPrefixASCII(maskPath, "/internal/") &&
		(len(maskPath) >= 18 && (eqFoldASCII(maskPath[len(maskPath)-9:], "/dispatch") || eqFoldASCII(maskPath[len(maskPath)-7:], "/invoke"))) {
		maskPath = maskPath[9:] // avoid internal RPC dispatcher "/internal/v3/dispatch" polluting human "/admin" morpheme
	}
	lo, hi := matchFoldLiteralMask128(bizPathMask128, maskPath, true)
	b.vec[1] |= lo
	b.vec[2] |= hi
	if hi&(uint64(1)<<(bizCueNonBizHarness-64)) != 0 {
		b.vec.Set(bizDimNonBizProbePath)
	}
	if b.vec.Bit(bizDimNonBizProbePath) {
		return
	}

	depth, hasID, hasVer, leadH := observePathTokenHashes(&b.vec, pathBytes)
	b.leadPathSegHash = leadH
	switch {
	case depth <= 0:
		b.vec.Set(bizDimPathRoot)
	case depth == 1:
		b.vec.Set(bizDimPathDepth1)
	case depth == 2:
		b.vec.Set(bizDimPathDepth2)
	case depth == 3:
		b.vec.Set(bizDimPathDepth3)
	default:
		b.vec.Set(bizDimPathDepth4Plus)
	}
	if hasID {
		b.vec.Set(bizDimPathEntityIDSeg)
	}
	if hasVer {
		b.vec.Set(bizDimPathAPIVersion)
	}
}

func isRPCOperationHeaderName(nb []byte) bool {
	switch len(nb) {
	case 8:
		return eqFoldASCII(nb, "x-action")
	case 10:
		return eqFoldASCII(nb, "soapaction")
	case 12:
		return eqFoldASCII(nb, "x-rpc-method") || eqFoldASCII(nb, "x-bff-action")
	case 23:
		return eqFoldASCII(nb, "x-apollo-operation-name")
	case 24:
		return eqFoldASCII(nb, "x-graphql-operation-name")
	}
	return false
}

func (b *httpBizAccum) observeHeaderName(propRole ragel.Role, name string) {
	b.pendingEncHdr = 0
	b.pendingBizHdr = 0
	if propRole != 0 || len(name) < 6 || len(name) > 40 {
		return
	}
	c0 := name[0] | 32
	nb := unsafe.Slice(unsafe.StringData(name), len(name))
	if (c0 == 'x' || c0 == 's') && isRPCOperationHeaderName(nb) {
		b.pendingBizHdr = 1
		return
	}
	if c0 != 'x' && c0 != 'e' {
		return
	}
	if len(nb) == 10 && eqFoldASCII(nb, "encryption") {
		b.pendingEncHdr = 1
		return
	}
	lo := matchFoldLiteralMask(bizEncMetaMask, nb, false)
	if lo&(1<<encMetaHdrNationalSM) != 0 {
		b.pendingEncHdr = 2
	} else if lo&(1<<encMetaHdrGateway) != 0 {
		b.pendingEncHdr = 1
	}
}

func (b *httpBizAccum) observeRequestHeader(propRole ragel.Role, hdrName string, raw []byte) {
	b.modalities |= BizModHeaders
	pendBiz := b.pendingBizHdr
	b.pendingBizHdr = 0
	if pendBiz != 0 {
		tv := trimASCIISpaceBytes(raw)
		if len(tv) > 0 && len(tv) <= 192 {
			b.vec.Set(bizDimHasRPCOpHdr)
			b.vec[5] |= matchFoldLiteralMask(bizDispatchHostMask64, tv, false)
			pLo, pHi := matchFoldLiteralMask128(bizPathMask128, tv, false)
			b.vec[1] |= pLo &^ (1 << bizCueRPCGateway)
			b.vec[2] |= pHi
			kLo, kHi := matchFoldLiteralMask128(bizKeyLiteralMask, tv, false)
			b.vec[3] |= kLo
			b.vec[4] |= kHi
			observeAuxTokenHashes(&b.vec, tv, 3328, 256, 0x1111, false)
		}
		return
	}
	pend := b.pendingEncHdr
	b.pendingEncHdr = 0

	if pend != 0 {
		tv := trimASCIISpaceBytes(raw)
		if len(tv) > 0 && !eqFoldASCII(tv, "false") && !eqFoldASCII(tv, "0") && !eqFoldASCII(tv, "none") {
			vLo := matchFoldLiteralMask(bizEncMetaMask, tv, false)
			if pend == 2 || vLo&(1<<encMetaValNationalSM) != 0 {
				b.encObserved |= encObservedNationalSM
			} else {
				b.encObserved |= encObservedGatewayHdr
			}
		}
		return
	}

	switch propRole {
	case plans.HeaderHost:
		if len(raw) >= 5 && len(raw) <= 128 && !b.vec.Bit(bizDimNonBizProbePath) &&
			!eqFoldASCII(raw, "access.log") && !eqFoldASCII(raw, "localhost") {
			if h := observeAuxTokenHashes(&b.vec, raw, 3008, 320, 0x2222, true); h != 0 && b.hostLeadHash == 0 {
				b.hostLeadHash = h
			}
		}
	case plans.HeaderTransferEncoding:
		b.vec.Set(bizDimTEChunked)
	case plans.HeaderContentEncoding:
		tv := trimASCIISpaceBytes(raw)
		if len(tv) == 2 && eqFoldASCII(tv, "br") {
			b.encTransportCompressed = true
			return
		}
		lo := matchFoldLiteralMask(bizEncMetaMask, tv, false)
		if lo&(1<<encMetaCERFC8188) != 0 {
			b.encObserved |= encObservedGatewayHdr
		} else if lo&(1<<encMetaCECompressed) != 0 {
			b.encTransportCompressed = true
		}
	case plans.HeaderContentType:
		lo := matchFoldLiteralMask(bizEncMetaMask, raw, false)
		if lo&(1<<encMetaMIMEJose) != 0 {
			b.encObserved |= encObservedJWE
		} else if lo&(1<<encMetaMIMEStandard) != 0 {
			b.encObserved |= encObservedPGPPKCS7
		} else if lo&(1<<encMetaMIMEMedia) != 0 {
			b.encMediaOrMultipart = true
		}
		switch {
		case containsMIMEFoldASCII(raw, "application/graphql"):
			b.vec.Set(bizDimCTGraphQL)
			b.vec.Set(64 + bizCueRPCGateway)
		case containsMIMEFoldASCII(raw, "application/json") || containsMIMEFoldASCII(raw, "+json"):
			b.vec.Set(bizDimCTJSON)
		case containsMIMEFoldASCII(raw, "x-www-form-urlencoded"):
			b.vec.Set(bizDimCTForm)
		case containsMIMEFoldASCII(raw, "multipart/form-data"):
			b.vec.Set(bizDimCTMultipart)
		case containsMIMEFoldASCII(raw, "grpc") || containsMIMEFoldASCII(raw, "protobuf"):
			b.vec.Set(bizDimCTGRPCProto)
			b.vec.Set(64 + bizCueRPCGateway)
		case containsMIMEFoldASCII(raw, "xml"):
			b.vec.Set(bizDimCTXMLSOAP)
			if containsMIMEFoldASCII(raw, "soap+xml") {
				b.vec.Set(64 + bizCueRPCGateway)
			}
		case containsMIMEFoldASCII(raw, "text/plain") || containsMIMEFoldASCII(raw, "text/markdown"):
			b.vec.Set(bizDimCTTextPlain)
		}
	case plans.HeaderRPC, plans.HeaderConnect:
		b.vec.Set(bizDimCTGRPCProto)
		b.vec.Set(64 + bizCueRPCGateway)
	case plans.HeaderSignature:
		b.vec.Set(bizDimHasSigHdr)
		b.vec.Set(192 + bizCueSign)
	case plans.HeaderAuth, plans.HeaderAPIKey:
		b.vec.Set(bizDimHasAuthHdr)
		if propRole == plans.HeaderAuth {
			tv := trimASCIISpaceBytes(raw)
			if len(tv) > 64 {
				if len(tv) > 7 && eqFoldASCII(tv[:7], "bearer ") {
					tv = trimASCIISpaceBytes(tv[7:])
				}
				if isCompactJWEToken(tv) {
					b.encObserved |= encObservedJWE
				}
			}
		}
	}
}

func (b *httpBizAccum) observeKey(loc ParamLocation, parent int32, name string, aliasBit int) {
	if len(name) >= 2 && name[0] == '"' && name[len(name)-1] == '"' {
		name = name[1 : len(name)-1]
	}
	n := len(name)
	if n == 0 {
		return
	}
	if loc == LocQuery {
		b.modalities |= BizModQuery
		b.queryKeyTotal++
	} else if loc == LocBody {
		b.modalities |= BizModReqBody
		b.jsonKeyTotal++
	}
	if aliasBit >= 0 && aliasBit < 128 {
		b.vec.Set(192 + aliasBit)
		if loc == LocQuery {
			b.vec.Set(bizDimQueryKeyMorpheme)
		} else {
			b.vec.Set(bizDimBodyKeyMorpheme)
		}
	}
	if n == 1 && (name[0] == 'q' || name[0] == 'Q') {
		if (b.vec[1]|b.vec[2]) == 0 || b.vec.Bit(64+bizCueSearch) || b.vec.Bit(64+bizCueRPCGateway) {
			b.vec.Set(192 + bizCueSearch)
			if loc == LocQuery {
				b.vec.Set(bizDimQueryKeyMorpheme)
			} else {
				b.vec.Set(bizDimBodyKeyMorpheme)
			}
		}
	} else if n == 2 && eqFoldTrimJSONKey(name, "kw") {
		b.vec.Set(192 + bizCueSearch)
		if loc == LocQuery {
			b.vec.Set(bizDimQueryKeyMorpheme)
		} else {
			b.vec.Set(bizDimBodyKeyMorpheme)
		}
	}
	if n >= 2 && n <= 64 {
		raw := unsafe.Slice(unsafe.StringData(name), n)
		if n >= 3 {
			lo, hi := matchFoldLiteralMask128(bizKeyLiteralMask, raw, loc == LocQuery)
			if lo != 0 || hi != 0 {
				b.vec[3] |= lo
				b.vec[4] |= hi
				if loc == LocQuery {
					b.vec.Set(bizDimQueryKeyMorpheme)
				} else {
					b.vec.Set(bizDimBodyKeyMorpheme)
				}
			}
			if !b.vec.Bit(bizDimNonBizProbePath) && b.hashedKeys < 28 {
				b.hashedKeys++
				if kh := observeKeyTokenHashes(&b.vec, raw, loc == LocQuery); kh != 0 {
					if b.firstKeyHash == 0 {
						b.firstKeyHash = kh
					}
					if b.leadPathSegHash != 0 {
						pk := (b.leadPathSegHash * 2654435761) ^ (kh * 2246822519)
						pk ^= pk >> 15
						b.vec.Set(5376 + int(pk%512))
					}
				}
			}
		}
		if loc == LocBody {
			if eqFoldTrimJSONKey(name, "iv") || eqFoldTrimJSONKey(name, "tag") || eqFoldTrimJSONKey(name, "nonce") {
				b.encHasJWEIVOrTag = true
				b.encKeyMask |= 1 << encMetaKeyCompanion
			}
			if n >= 3 {
				eLo := matchFoldLiteralMask(bizEncMetaMask, raw, false)
				if eLo != 0 {
					b.encKeyMask |= uint32(eLo & 0x7fffffff)
					if eLo&(1<<encMetaKeyNationalSM) != 0 {
						b.encObserved |= encObservedNationalSM
					}
				}
			}
		}
	}
	if dk := isBizDispatchKey(name); dk != 0 {
		if dk == 3 && loc == LocQuery {
			b.vec.Set(192 + bizCueSearch)
			b.vec.Set(bizDimQueryKeyMorpheme)
		} else {
			b.pendingDispatchPar = parent
			if loc == LocQuery {
				b.pendingDispatchLoc = 1
			} else {
				b.pendingDispatchLoc = dk
			}
		}
	} else if b.pendingDispatchPar == parent {
		b.pendingDispatchLoc = 0
	}
}

func trimJSONQuotesBytes(b []byte) []byte {
	if len(b) >= 2 && b[0] == '"' && b[len(b)-1] == '"' {
		return b[1 : len(b)-1]
	}
	return b
}

func isWrapperFieldKey(keyName string) bool {
	if len(keyName) >= 2 && keyName[0] == '"' && keyName[len(keyName)-1] == '"' {
		keyName = keyName[1 : len(keyName)-1]
	}
	switch len(keyName) {
	case 1:
		return keyName[0] == 'd' || keyName[0] == 'v' || keyName[0] == 'p'
	case 3:
		return eqFoldTrimJSONKey(keyName, "msg") || eqFoldTrimJSONKey(keyName, "raw")
	case 4:
		return eqFoldTrimJSONKey(keyName, "data") || eqFoldTrimJSONKey(keyName, "body")
	case 7:
		return eqFoldTrimJSONKey(keyName, "payload") || eqFoldTrimJSONKey(keyName, "content")
	}
	return false
}

func isCurrencyOrSideEnum(raw []byte) bool {
	switch len(raw) {
	case 3:
		return eqFoldASCII(raw, "cny") || eqFoldASCII(raw, "usd") || eqFoldASCII(raw, "eur") ||
			eqFoldASCII(raw, "jpy") || eqFoldASCII(raw, "gbp") || eqFoldASCII(raw, "hkd") ||
			eqFoldASCII(raw, "buy") || eqFoldASCII(raw, "gtc") || eqFoldASCII(raw, "ioc") || eqFoldASCII(raw, "fok")
	case 4:
		return eqFoldASCII(raw, "sell") || eqFoldASCII(raw, "usdt")
	case 5:
		return eqFoldASCII(raw, "limit")
	}
	return false
}

func extractGraphQLRootOpsInto(dst, sub []byte) int {
	n := len(sub)
	out := 0
	braceDepth := 0
	parenDepth := 0
	inQuote := false
	escapedQuotes := false
	for i := 0; i+1 < n; i++ {
		if sub[i] == '\\' && sub[i+1] == '"' {
			escapedQuotes = true
			break
		}
		if sub[i] == '"' {
			break
		}
	}
	rootFields := 0
	i := 0
	for i < n && out+4 < len(dst) {
		c := sub[i]
		if c == '\\' && i+1 < n {
			nx := sub[i+1]
			if nx == 'n' || nx == 'r' || nx == 't' {
				i += 2
				continue
			}
			if escapedQuotes && nx == '"' {
				inQuote = !inQuote
				i += 2
				continue
			}
		}
		if !escapedQuotes && c == '"' {
			inQuote = !inQuote
			i++
			continue
		}
		if inQuote {
			if c == '\\' && i+1 < n {
				i += 2
			} else {
				i++
			}
			continue
		}
		if c == '(' {
			parenDepth++
			i++
			continue
		}
		if c == ')' {
			if parenDepth > 0 {
				parenDepth--
			}
			i++
			continue
		}
		if parenDepth > 0 {
			i++
			continue
		}
		if c == '{' {
			braceDepth++
			i++
			continue
		}
		if c == '}' {
			if braceDepth > 0 {
				braceDepth--
			}
			i++
			continue
		}
		if braceDepth > 1 {
			i++
			continue
		}
		if c == '@' {
			i++
			for i < n && ((sub[i] >= 'A' && sub[i] <= 'Z') || (sub[i] >= 'a' && sub[i] <= 'z') || (sub[i] >= '0' && sub[i] <= '9') || sub[i] == '_') {
				i++
			}
			continue
		}
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' {
			start := i
			i++
			for i < n && ((sub[i] >= 'A' && sub[i] <= 'Z') || (sub[i] >= 'a' && sub[i] <= 'z') || (sub[i] >= '0' && sub[i] <= '9') || sub[i] == '_') {
				i++
			}
			tok := sub[start:i]
			// Look ahead past spaces/escaped-whitespace for ':' (GraphQL field alias!)
			j := i
			for j < n {
				if sub[j] == ' ' || sub[j] == '\t' || sub[j] == '\r' || sub[j] == '\n' {
					j++
				} else if sub[j] == '\\' && j+1 < n && (sub[j+1] == 'n' || sub[j+1] == 'r' || sub[j+1] == 't') {
					j += 2
				} else {
					break
				}
			}
			if braceDepth == 1 && j < n && sub[j] == ':' {
				i = j + 1
				continue
			}
			if eqFoldASCII(tok, "query") || eqFoldASCII(tok, "mutation") || eqFoldASCII(tok, "subscription") || eqFoldASCII(tok, "fragment") || eqFoldASCII(tok, "on") {
				continue
			}
			if braceDepth == 1 {
				rootFields++
				if rootFields > 3 {
					break
				}
			}
			if len(tok) > len(dst)-out-1 {
				tok = tok[:len(dst)-out-1]
			}
			if out > 0 {
				dst[out] = ' '
				out++
			}
			copy(dst[out:], tok)
			out += len(tok)
			continue
		}
		i++
	}
	return out
}

func isFHIRResourceTypeValue(raw []byte) bool {
	switch len(raw) {
	case 4:
		return eqFoldASCII(raw, "slot")
	case 5:
		return eqFoldASCII(raw, "claim")
	case 7:
		return eqFoldASCII(raw, "patient")
	case 8:
		return eqFoldASCII(raw, "schedule") || eqFoldASCII(raw, "coverage")
	case 9:
		return eqFoldASCII(raw, "encounter") || eqFoldASCII(raw, "procedure")
	case 11:
		return eqFoldASCII(raw, "appointment") || eqFoldASCII(raw, "observation")
	case 12:
		return eqFoldASCII(raw, "practitioner")
	case 16:
		return eqFoldASCII(raw, "diagnosticreport")
	case 17:
		return eqFoldASCII(raw, "medicationrequest")
	case 18:
		return eqFoldASCII(raw, "medicationdispense") || eqFoldASCII(raw, "clinicalimpression")
	}
	return false
}

func (b *httpBizAccum) observeGraphQLPrefix(sub []byte) {
	if containsMIMEFoldASCII(sub, "__schema") || containsMIMEFoldASCII(sub, "fullschemaexploit") || containsMIMEFoldASCII(sub, "introspectionquery") {
		b.sawGraphQLIntro = true
		return
	}
	var opsBuf [192]byte
	opsLen := extractGraphQLRootOpsInto(opsBuf[:], sub)
	target := sub[:min(len(sub), 96)]
	if opsLen > 0 {
		target = opsBuf[:opsLen]
	}
	dLo := matchFoldLiteralMask(bizDispatchHostMask64, target, false)
	pLo, pHi := matchFoldLiteralMask128(bizPathMask128, target, false)
	kLo, kHi := matchFoldLiteralMask128(bizKeyLiteralMask, target, false)
	pLo &^= 1 << bizCueRPCGateway
	b.vec[5] |= dLo
	b.vec[1] |= pLo
	b.vec[2] |= pHi
	b.vec[3] |= kLo
	b.vec[4] |= kHi
	if dLo&(1<<bizCueRPCGateway) != 0 || eqFoldASCII(target, "__typename") || containsMIMEFoldASCII(target, "__typename") {
		b.sawGraphQLIntro = true
	}
	if (dLo&^(1<<bizCueRPCGateway))|pLo|pHi|kLo|kHi != 0 {
		b.sawGraphQLDomainOp = true
	}
	if !b.sawGraphQLIntro || b.sawGraphQLDomainOp {
		observeAuxTokenHashes(&b.vec, target, 3328, 256, 0x1111, false)
	}
}

func looksLikeGraphQLDoc(raw []byte) bool {
	tv := trimASCIISpaceBytes(raw)
	for len(tv) >= 2 && tv[0] == '\\' && (tv[1] == 'n' || tv[1] == 'r' || tv[1] == 't') {
		tv = trimASCIISpaceBytes(tv[2:])
	}
	if len(tv) < 5 {
		return false
	}
	if tv[0] == '{' {
		return true
	}
	return sliceHasPrefixASCII(tv, "query ") || sliceHasPrefixASCII(tv, "query{") || sliceHasPrefixASCII(tv, "query(") ||
		sliceHasPrefixASCII(tv, "mutation ") || sliceHasPrefixASCII(tv, "mutation{") || sliceHasPrefixASCII(tv, "mutation(") ||
		sliceHasPrefixASCII(tv, "subscription ") || sliceHasPrefixASCII(tv, "fragment ")
}

func (b *httpBizAccum) observeValue(loc ParamLocation, parent int32, keyName string, raw []byte) {
	if loc == LocQuery {
		b.modalities |= BizModQuery
	} else if loc == LocBody {
		b.modalities |= BizModReqBody
	}
	raw = trimJSONQuotesBytes(raw)
	n := len(raw)
	if n == 0 {
		return
	}

	// 1. Dispatch / GraphQL action value inspection
	if b.pendingDispatchLoc != 0 && (parent == b.pendingDispatchPar || isBizDispatchKey(keyName) != 0) {
		if b.pendingDispatchLoc == 3 {
			if looksLikeGraphQLDoc(raw) {
				b.observeGraphQLPrefix(raw[:min(n, 320)])
			} else if (b.vec[1]|b.vec[2]) == 0 || b.vec.Bit(64+bizCueSearch) || b.vec.Bit(64+bizCueRPCGateway) {
				b.vec.Set(192 + bizCueSearch)
				b.vec.Set(bizDimBodyKeyMorpheme)
			}
		} else if n <= 128 {
			if eqFoldASCII(raw, "noop") || eqFoldASCII(raw, "ping") || eqFoldASCII(raw, "echo") || eqFoldASCII(raw, "sys.version") || sliceHasPrefixASCII(raw, "fullschemaexploit") {
				b.vec.Set(bizDimNonBizProbePath)
			} else {
				b.vec[5] |= matchFoldLiteralMask(bizDispatchHostMask64, raw, loc == LocQuery)
				observeAuxTokenHashes(&b.vec, raw, 3328, 256, 0x1111, false)
			}
		}
	}

	// 2. Value-shape physical proofs (money, currency/side, URL callback, LLM message role)
	if n <= 20 && isNumericOrMoneyText(raw) && len(keyName) >= 3 && len(keyName) <= 28 {
		kraw := unsafe.Slice(unsafe.StringData(keyName), len(keyName))
		lo := matchFoldLiteralMask(bizKeyLiteralMask, kraw, loc == LocQuery)
		if lo&((1<<bizCueAmount)|(1<<bizCueRefund)|(1<<bizCueWithdraw)|(1<<bizCueTradeOrder)) != 0 {
			b.vec.Set(bizDimValMoneyNumeric)
		}
	} else if isCurrencyOrSideEnum(raw) {
		b.vec.Set(bizDimValCurrencyOrSide)
	} else if n >= 7 && n <= 256 && (sliceHasPrefixASCII(raw, "https://") || sliceHasPrefixASCII(raw, "http://") || sliceHasPrefixASCII(raw, "/fhir/")) {
		b.vec.Set(bizDimValCallbackURL)
		if sliceHasPrefixASCII(raw, "/fhir/") {
			pLo, pHi := matchFoldLiteralMask128(bizPathMask128, raw, false)
			b.vec[1] |= pLo
			b.vec[2] |= pHi
		}
	} else if loc == LocBody && n >= 4 && n <= 9 && eqFoldTrimJSONKey(keyName, "role") {
		if eqFoldASCII(raw, "user") || eqFoldASCII(raw, "system") || eqFoldASCII(raw, "assistant") || eqFoldASCII(raw, "developer") || eqFoldASCII(raw, "tool") {
			b.vec.Set(bizDimValLLMRole)
		}
	} else if loc == LocBody && n >= 4 && n <= 20 && eqFoldTrimJSONKey(keyName, "resourcetype") {
		if isFHIRResourceTypeValue(raw) {
			b.vec.Set(64 + bizCueFHIRClinical)
			b.vec.Set(320 + bizCueBookingReserve)
		}
	} else if n >= 6 && n <= 64 && eqFoldTrimJSONKey(keyName, "grant_type") {
		if eqFoldASCII(raw, "password") {
			b.vec.Set(320 + bizCueLogin)
		} else if eqFoldASCII(raw, "refresh_token") || eqFoldASCII(raw, "client_credentials") || eqFoldASCII(raw, "authorization_code") || containsMIMEFoldASCII(raw, "jwt-bearer") || containsMIMEFoldASCII(raw, "token-exchange") {
			b.vec.Set(320 + bizCueToken)
		}
	}

	// 3. Single-pass Application-Layer Encryption inspection on body values
	if loc == LocBody {
		if n >= 64 && raw[0] == 'e' && raw[1] == 'y' && raw[2] == 'J' && isCompactJWEToken(raw) {
			b.encObserved |= encObservedJWE
			return
		}
		if n >= 3 && n <= 36 {
			if eqFoldASCII(raw, "aes") || eqFoldASCII(raw, "rsa") {
				if len(keyName) >= 7 {
					kLo := matchFoldLiteralMask(bizEncMetaMask, unsafe.Slice(unsafe.StringData(keyName), len(keyName)), false)
					if kLo&(1<<encMetaKeyEncType|1<<encMetaKeyCompanion) != 0 {
						b.encHasEncTypeAES = true
					}
				}
			} else if n >= 7 {
				vLo := matchFoldLiteralMask(bizEncMetaMask, raw, false)
				if vLo&(1<<encMetaValNationalSM) != 0 {
					b.encObserved |= encObservedNationalSM
				} else if vLo&(1<<encMetaValAEADAlg) != 0 {
					b.encHasEncTypeAES = true
					b.encKeyMask |= 1 << encMetaKeyCompanion
				}
			}
		}
		if n >= 44 && b.encKeyMask&(1<<encMetaKeyCipherCarrier|1<<encMetaKeyBizContent|1<<encMetaKeyJWEField) != 0 && len(keyName) >= 3 {
			kLo := matchFoldLiteralMask(bizEncMetaMask, unsafe.Slice(unsafe.StringData(keyName), len(keyName)), false)
			if kLo&(1<<encMetaKeyCipherCarrier) != 0 && raw[0] != '{' && raw[0] != '[' && isEncodedCiphertextBlob(raw, 32) {
				b.encHasHighEntropyCarry = true
			} else if kLo&(1<<encMetaKeyBizContent) != 0 && raw[0] != '{' && raw[0] != '[' && isEncodedCiphertextBlob(raw, 32) {
				b.encHasHighEntropyCarry = true
			}
		}
		if n >= 88 && !b.encTransportCompressed && !b.encMediaOrMultipart && b.jsonKeyTotal <= 2 && isWrapperFieldKey(keyName) {
			if isOpaqueArmoredCiphertext(raw) {
				b.opaqueWrapperCandidate = true
			}
		}
	}
}

func (b *httpBizAccum) observeRawBody(raw []byte) {
	n := len(raw)
	if n == 0 {
		return
	}
	b.modalities |= BizModReqBody
	tv := trimASCIISpaceBytes(raw)
	tn := len(tv)
	if tn < 12 {
		return
	}
	// 1. XML / SOAP business & envelope inspection (scan up to 2048B past SOAP/XXE DOCTYPE preamble)
	if tv[0] == '<' {
		b.vec.Set(bizDimCTXMLSOAP)
		sub := tv[:min(tn, 2048)]
		eLo := matchFoldLiteralMask(bizEncMetaMask, sub, false)
		if eLo&(1<<encMetaSOAPEnvelope) != 0 {
			b.vec.Set(64 + bizCueRPCGateway)
		}
		pLo, pHi := matchFoldLiteralMask128(bizPathMask128, sub, false)
		b.vec[1] |= pLo
		b.vec[2] |= pHi
		kLo, kHi := matchFoldLiteralMask128(bizKeyLiteralMask, sub, false)
		b.vec[3] |= kLo
		b.vec[4] |= kHi
		observeAuxTokenHashes(&b.vec, sub[:min(len(sub), 384)], 3328, 256, 0x1111, false)
		return
	}
	// 1b. Raw GraphQL document (`Content-Type: application/graphql`)
	if tv[0] == '{' || sliceHasPrefixASCII(tv, "query ") || sliceHasPrefixASCII(tv, "mutation ") || sliceHasPrefixASCII(tv, "subscription ") {
		if tv[0] != '{' || findByte(tv[:min(tn, 64)], ':') < 0 {
			b.vec.Set(bizDimCTGraphQL)
			b.vec.Set(64 + bizCueRPCGateway)
			b.observeGraphQLPrefix(tv[:min(tn, 320)])
			return
		}
	}
	// 1c. Raw Multipart Form-Data frame boundary (`------Boundary...`)
	if tn >= 32 && tv[0] == '-' && tv[1] == '-' && tv[2] == '-' && tv[3] == '-' && containsMIMEFoldASCII(tv[:min(tn, 256)], "content-disposition:") {
		b.vec.Set(bizDimCTMultipart)
		b.vec.Set(64 + bizCueUpload)
		return
	}
	// 2. PGP Armored Message
	if tn >= 48 && tv[0] == '-' && sliceHasPrefixASCII(tv, "-----BEGIN PGP MESSAGE-----") {
		b.encObserved |= encObservedPGPPKCS7
		return
	}
	// 3. Compact 5-part JWE raw body
	if tn >= 64 && tv[0] == 'e' && tv[1] == 'y' && tv[2] == 'J' && isCompactJWEToken(tv) {
		b.encObserved |= encObservedJWE
		return
	}
	// 4. Opaque Full-Body Ciphertext (Base64 / Hex / Raw Binary)
	if b.encTransportCompressed || b.encMediaOrMultipart {
		return
	}
	if isOpaqueArmoredCiphertext(tv) {
		b.encObserved |= encObservedOpaqueCipher
		return
	}
	if tn >= 64 && !hasKnownBinaryMagic(raw) && isUniformRandomBinary(raw[:min(n, 256)]) {
		b.encObserved |= encObservedOpaqueCipher
	}
}

// ==================== Cryptographic Format & Entropy Verifiers (Stack-Only, O(1)) ====================

func isB64URLChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
}

func isCompactJWEToken(raw []byte) bool {
	n := len(raw)
	if n < 60 || raw[0] != 'e' || raw[1] != 'y' || raw[2] != 'J' {
		return false
	}
	var dots [4]int
	dotCnt := 0
	for i := 0; i < n; i++ {
		c := raw[i]
		if c == '.' {
			if dotCnt >= 4 {
				return false
			}
			dots[dotCnt] = i
			dotCnt++
		} else if !isB64URLChar(c) && c != '=' {
			return false
		}
	}
	if dotCnt != 4 {
		return false
	}
	protLen := dots[0]
	ivLen := dots[2] - dots[1] - 1
	ctLen := dots[3] - dots[2] - 1
	tagLen := n - dots[3] - 1
	if protLen < 16 || ivLen < 8 || ctLen < 16 || tagLen < 12 || tagLen > 64 {
		return false
	}
	var hdrDec [144]byte
	dn, ok := decodeB64PrefixInto(hdrDec[:], raw[:min(protLen, 192)])
	if !ok || dn < 10 {
		return false
	}
	lo, _ := bizEncMetaMask.Matches(hdrDec[:dn])
	return lo&(1<<encMetaJWEHeader) != 0
}

func decodeB64PrefixInto(dst, src []byte) (int, bool) {
	out := 0
	var acc uint32
	bitsAcc := 0
	for i := 0; i < len(src); i++ {
		c := src[i]
		if c == '=' || c == '\r' || c == '\n' {
			continue
		}
		var v uint32
		switch {
		case c >= 'A' && c <= 'Z':
			v = uint32(c - 'A')
		case c >= 'a' && c <= 'z':
			v = uint32(c-'a') + 26
		case c >= '0' && c <= '9':
			v = uint32(c-'0') + 52
		case c == '+' || c == '-':
			v = 62
		case c == '/' || c == '_':
			v = 63
		default:
			return 0, false
		}
		acc = (acc << 6) | v
		bitsAcc += 6
		if bitsAcc >= 8 {
			bitsAcc -= 8
			dst[out] = byte(acc >> uint(bitsAcc))
			out++
			if out == len(dst) {
				return out, true
			}
		}
	}
	return out, out >= 8
}

func decodeHexPrefixInto(dst, src []byte) (int, bool) {
	maxPairs := min(len(dst), len(src)/2)
	out := 0
	for i := 0; i < maxPairs; i++ {
		c1, c2 := src[2*i], src[2*i+1]
		if (c1 == '\r' || c1 == '\n' || c2 == '\r' || c2 == '\n') && out >= 36 {
			return out, true
		}
		h1, ok1 := dlpHexNibble(c1)
		h2, ok2 := dlpHexNibble(c2)
		if !ok1 || !ok2 {
			return 0, false
		}
		dst[out] = (h1 << 4) | h2
		out++
	}
	if len(src)&1 != 0 && findByte(src[:min(len(src), 256)], '\r') < 0 {
		return 0, false
	}
	tailCheck := min(len(src), 512)
	for i := out * 2; i < tailCheck; i++ {
		if src[i] == '\r' || src[i] == '\n' {
			break
		}
		if _, ok := dlpHexNibble(src[i]); !ok {
			return 0, false
		}
	}
	return out, out >= 16
}

func hasKnownBinaryMagic(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	switch b[0] {
	case 0x1f:
		return b[1] == 0x8b
	case 0x28:
		return b[1] == 0xb5 && b[2] == 0x2f && b[3] == 0xfd
	case 0x89:
		return b[1] == 'P' && b[2] == 'N' && b[3] == 'G'
	case 0xff:
		return b[1] == 0xd8 && b[2] == 0xff
	case 'G':
		return b[1] == 'I' && b[2] == 'F' && b[3] == '8'
	case '%':
		return b[1] == 'P' && b[2] == 'D' && b[3] == 'F'
	case 'P':
		return b[1] == 'K' && b[2] == 0x03 && b[3] == 0x04
	case 0x7f:
		return b[1] == 'E' && b[2] == 'L' && b[3] == 'F'
	case 'R':
		return b[1] == 'I' && b[2] == 'F' && b[3] == 'F'
	case 0x78:
		return b[1] == 0x01 || b[1] == 0x5e || b[1] == 0x9c || b[1] == 0xda
	case 0xac:
		return b[1] == 0xed && b[2] == 0x00 && b[3] == 0x05
	case 0x00:
		return b[1] == 0x00 && b[2] == 0x00
	}
	return false
}

func isUniformRandomBinary(sample []byte) bool {
	n := len(sample)
	if n < 32 {
		return false
	}
	var freq [256]uint16
	highCnt := 0
	ctrlCnt := 0
	for _, c := range sample {
		freq[c]++
		if c >= 0x80 {
			highCnt++
		} else if c < 0x20 && c != '\t' && c != '\n' && c != '\r' {
			ctrlCnt++
		}
	}
	if highCnt*4 < n || ctrlCnt == 0 {
		return false
	}
	if utf8.Valid(sample) {
		return false
	}
	invN := 1.0 / float64(n)
	ent := 0.0
	distinct := 0
	for _, c := range freq {
		if c == 0 {
			continue
		}
		distinct++
		p := float64(c) * invN
		ent -= p * math.Log2(p)
	}
	if n > 128 {
		return ent >= 6.45 && distinct >= 72
	}
	if n >= 64 {
		return ent >= 5.75 && distinct >= (n*58)/100
	}
	return ent >= 4.85 && distinct >= (n*55)/100
}

func isEncodedCiphertextBlob(raw []byte, minDecoded int) bool {
	var dec [96]byte
	if dn, ok := decodeHexPrefixInto(dec[:], raw); ok && dn >= minDecoded {
		return !hasKnownBinaryMagic(dec[:dn]) && isUniformRandomBinary(dec[:dn])
	}
	if dn, ok := decodeB64PrefixInto(dec[:], raw[:min(len(raw), 160)]); ok && dn >= minDecoded {
		return !hasKnownBinaryMagic(dec[:dn]) && isUniformRandomBinary(dec[:dn])
	}
	return false
}

func isOpaqueArmoredCiphertext(raw []byte) bool {
	n := len(raw)
	if n >= 128 && ((n&1) == 0 || findByte(raw[:min(n, 256)], '\r') >= 72) {
		var dec [96]byte
		if dn, ok := decodeHexPrefixInto(dec[:], raw); ok && dn >= 36 {
			if !hasKnownBinaryMagic(dec[:dn]) && isUniformRandomBinary(dec[:dn]) {
				return true
			}
		}
	}
	if n >= 88 && findByte(raw[:min(n, 128)], '.') < 0 && findByte(raw[:min(n-4, 128)], '=') < 0 {
		tailStart := max(0, n-32)
		for i := tailStart; i < n; i++ {
			c := raw[i]
			if !isB64URLChar(c) && c != '+' && c != '/' && (c != '=' || i < n-3) && c != '\r' && c != '\n' {
				return false
			}
		}
		var dec [96]byte
		if dn, ok := decodeB64PrefixInto(dec[:], raw[:min(n, 144)]); ok && dn >= 64 {
			if !hasKnownBinaryMagic(dec[:dn]) && isUniformRandomBinary(dec[:dn]) {
				return true
			}
		}
	}
	return false
}

func (b *httpBizAccum) resolveAppEncryption(isUpload bool) (bool, HTTPAppEncryptionKind, float32) {
	obs := b.encObserved
	if b.encKeyMask&(1<<encMetaKeyJWEField) != 0 && b.encKeyMask&(1<<encMetaKeyCipherCarrier) != 0 && b.encHasJWEIVOrTag {
		obs |= encObservedJWE
	}
	if b.encHasHighEntropyCarry {
		if b.encKeyMask&(1<<encMetaKeyCipherCarrier) != 0 && (b.encKeyMask&(1<<encMetaKeyCompanion) != 0 || b.encHasEncTypeAES || b.encHasJWEIVOrTag) {
			obs |= encObservedJSONAEAD
		} else if b.encKeyMask&(1<<encMetaKeyBizContent) != 0 && b.encHasEncTypeAES {
			obs |= encObservedJSONAEAD
		}
	}
	if b.opaqueWrapperCandidate && !isUpload && !b.encTransportCompressed && !b.encMediaOrMultipart &&
		b.encKeyMask&(1<<encMetaKeyHashOrToken) == 0 && b.jsonKeyTotal <= 2 {
		obs |= encObservedOpaqueCipher
	}

	switch {
	case obs&encObservedJWE != 0:
		return true, AppEncJWE, 0.98
	case obs&encObservedNationalSM != 0:
		return true, AppEncNationalSMEnvelope, 0.97
	case obs&encObservedPGPPKCS7 != 0:
		return true, AppEncPGPPKCS7COSE, 0.97
	case obs&encObservedGatewayHdr != 0:
		return true, AppEncGatewayCipherHeader, 0.95
	case obs&encObservedJSONAEAD != 0:
		return true, AppEncJSONAEADEnvelope, 0.96
	case obs&encObservedOpaqueCipher != 0 && !isUpload && !b.encTransportCompressed && !b.encMediaOrMultipart:
		return true, AppEncOpaqueCiphertext, 0.89
	}
	return false, AppEncNone, 0
}

func (b *httpBizAccum) observeResponseStatus(code int) {
	if code <= 0 {
		return
	}
	b.modalities |= BizModRespStatus
	b.respStatus = uint16(code)
	b.vec.Set(bizDimRespPresent)
	switch {
	case code == 200:
		b.vec.Set(bizDimResp200)
	case code == 201 || code == 202 || code == 204:
		b.vec.Set(bizDimResp201Or204)
	case code >= 300 && code < 400:
		b.vec.Set(bizDimResp3xx)
	case code == 401 || code == 403:
		b.vec.Set(bizDimResp401Or403)
	case code >= 400:
		b.vec.Set(bizDimResp4xx5xx)
	}
}

func (b *httpBizAccum) observeResponseHeader(role ragel.Role, val []byte) {
	b.modalities |= BizModHeaders
	switch role {
	case plans.HeaderDisposition:
		b.vec.Set(bizDimRespAttachment)
		b.vec.Set(64 + bizCueExport)
	case plans.HeaderContentType:
		switch {
		case containsMIMEFoldASCII(val, "text/event-stream"):
			b.vec.Set(bizDimRespCTEventStream)
		case containsMIMEFoldASCII(val, "fhir+json"):
			b.vec.Set(bizDimRespFHIRorAuthChal)
			b.vec.Set(bizDimRespCTJSON)
		case containsMIMEFoldASCII(val, "application/json") || containsMIMEFoldASCII(val, "+json"):
			b.vec.Set(bizDimRespCTJSON)
		case containsMIMEFoldASCII(val, "text/html"):
			b.vec.Set(bizDimRespCTHTML)
		}
	case plans.HeaderChallenge:
		b.vec.Set(bizDimRespFHIRorAuthChal)
		b.vec.Set(384 + bizCueLogin)
	}
}

func (b *httpBizAccum) observeResponseKey(raw []byte) {
	if len(raw) == 0 {
		return
	}
	b.modalities |= BizModRespBody
	if len(raw) >= 3 && len(raw) <= 64 {
		b.vec[6] |= matchFoldLiteralMask(bizRespMask64, raw, false)
		kLo, kHi := matchFoldLiteralMask128(bizKeyLiteralMask, raw, false)
		b.vec[3] |= kLo
		b.vec[4] |= kHi
		if b.hashedKeys < 28 {
			b.hashedKeys++
			observeAuxTokenHashes(&b.vec, raw, 3328, 256, 0x3333, false)
		}
	}
}

func (p *httpProtocolFacts) finalizeBizVector() (HTTPBizVector, HTTPBizModalities, bool, HTTPAppEncryptionKind, float32) {
	b := &p.biz
	reqEv := &p.request
	respEv := &p.response

	mods := b.modalities
	if p.method != "" || reqEv.method != 0 {
		mods |= BizModMethod
	}
	if len(p.reqPath) > 0 {
		mods |= BizModPath
	}
	if p.seenHdrCount > 0 || reqEv.authorization || reqEv.cookie || reqEv.agent.present {
		mods |= BizModHeaders
	}
	if p.bodyBytes > 0 || p.structuredBody || p.jsonSeen {
		mods |= BizModReqBody
	}
	if respEv.status > 0 || b.respStatus > 0 {
		mods |= BizModRespStatus
	}
	if respEv.body.present || respEv.length > 0 {
		mods |= BizModRespBody
	}

	isUpload := reqEv.path.upload || reqEv.bodyUpload || p.isMultipart
	appEnc, encKind, encConf := b.resolveAppEncryption(isUpload)

	v := b.vec
	if b.isStaticExt {
		v.Set(bizDimPathStaticExt)
		v.Set(64 + bizCueStatic)
	}
	if reqEv.path.bulkExport || respEv.export {
		v.Set(64 + bizCueExport)
	}
	if isUpload {
		v.Set(bizDimCTMultipart)
		v.Set(64 + bizCueUpload)
	}
	if appEnc {
		v.Set(bizDimAppEncrypted)
	}
	if b.queryKeyTotal >= 1 {
		v.Set(bizDimQueryCnt1Plus)
	}
	if b.queryKeyTotal >= 3 {
		v.Set(bizDimQueryCnt3Plus)
	}
	if b.queryKeyTotal >= 6 {
		v.Set(bizDimQueryCnt6Plus)
	}
	if b.jsonKeyTotal >= 1 {
		v.Set(bizDimBodyKeyCnt1Plus)
	}
	if b.jsonKeyTotal >= 3 {
		v.Set(bizDimBodyKeyCnt3Plus)
	}
	if b.jsonKeyTotal >= 6 {
		v.Set(bizDimBodyKeyCnt6Plus)
	}
	if v.Bit(bizDimNonBizProbePath) || (b.sawGraphQLIntro && !b.sawGraphQLDomainOp) {
		var clean HTTPBizVector
		clean[0] = v[0] & ((1 << 32) - 1)
		if b.sawGraphQLIntro && !b.sawGraphQLDomainOp {
			clean.Set(bizDimGraphQLIntrospectOnly)
		}
		clean.Set(bizDimNonBizProbePath)
		b.vec = clean
		return clean, mods, appEnc, encKind, encConf
	}
	if b.respStatus == 0 && respEv.status > 0 {
		b.observeResponseStatus(respEv.status)
		v[0] |= b.vec[0]
	}

	hasPathM := (v[1] | v[2]) != 0
	hasKeyM := (v[3] | v[4]) != 0
	hasDispM := v[5] != 0
	hasRespM := v[6] != 0
	if hasPathM {
		v.Set(bizDimHasPathMorpheme)
	}
	if hasKeyM {
		v.Set(bizDimHasKeyMorpheme)
	}
	if hasDispM {
		v.Set(bizDimHasDispatchOrHost)
	}
	if hasRespM {
		v.Set(bizDimHasRespMorpheme)
	}
	if hasPathM && hasKeyM {
		v.Set(bizDimPathAndKeyBoth)
	}
	if hasPathM && hasRespM {
		v.Set(bizDimPathAndRespBoth)
	}
	if hasKeyM && hasRespM {
		v.Set(bizDimKeyAndRespBoth)
	}
	totM := bits.OnesCount64(v[1]) + bits.OnesCount64(v[2]) + bits.OnesCount64(v[3]) + bits.OnesCount64(v[4]) + bits.OnesCount64(v[5]) + bits.OnesCount64(v[6])
	if totM >= 2 {
		v.Set(bizDimMultiMorpheme2Plus)
	}

	// Single-pass O(nnz) Cross-Channel & Degree-2 Polynomial Morpheme Interaction Hashes
	if !v.Bit(bizDimNonBizProbePath) {
		var mBits [12]uint32
		mCnt := 0
		for w := 1; w <= 6; w++ {
			m := v[w]
			base := uint32(w << 6)
			for m != 0 {
				bit := uint32(bits.TrailingZeros64(m))
				m &= m - 1
				if mCnt < len(mBits) {
					mBits[mCnt] = base + bit
					mCnt++
				}
			}
		}
		// Block 64-71 (Dims 4096..4607): Exact Degree-2 Morpheme Conjunctions
		for i := 0; i < mCnt; i++ {
			for j := i + 1; j < mCnt; j++ {
				ph := (mBits[i] * 2654435761) ^ (mBits[j] * 2246822519)
				ph ^= ph >> 13
				v.Set(4096 + int(ph&511))
			}
		}
		vm := uint32(b.verbMode)
		if vm != 0 {
			vSalt := vm * 2246822519
			for i := 0; i < mCnt; i++ {
				ih := vSalt ^ (mBits[i] * 2654435761)
				ih ^= ih >> 13
				v.Set(3584 + int(ih&255))
			}
			if b.leadPathSegHash != 0 {
				lh := vSalt ^ (b.leadPathSegHash * 3266489917)
				lh ^= lh >> 15
				v.Set(3840 + int(lh&255))
			}
		}
		if b.hostLeadHash != 0 {
			hs := b.hostLeadHash * 668265263
			if b.leadPathSegHash != 0 {
				hl := hs ^ (b.leadPathSegHash * 2246822519)
				hl ^= hl >> 15
				v.Set(3840 + int(hl&255))
			}
			if b.firstKeyHash != 0 {
				hk := hs ^ (b.firstKeyHash * 3266489917)
				hk ^= hk >> 15
				v.Set(3840 + int(hk&255))
			}
			for i := 0; i < mCnt; i++ {
				hm := hs ^ (mBits[i] * 2654435761)
				hm ^= hm >> 14
				v.Set(5888 + int(hm&255))
			}
		}
	}

	b.vec = v
	return v, mods, appEnc, encKind, encConf
}

func (p *httpProtocolFacts) finalizeBusinessContext() HTTPBusinessContext {
	v, mods, appEnc, encKind, encConf := p.finalizeBizVector()

	m, err := loadDefaultHTTPBizModel()
	if err != nil || m == nil {
		return HTTPBusinessContext{
			Modalities:           mods,
			AppEncrypted:         appEnc,
			EncryptionKind:       encKind,
			EncryptionConfidence: encConf,
		}
	}

	dom, act, cnName, crit, conf := m.Predict(&v)
	if dom == "" || act == "" {
		return HTTPBusinessContext{
			Modalities:           mods,
			AppEncrypted:         appEnc,
			EncryptionKind:       encKind,
			EncryptionConfidence: encConf,
		}
	}

	var ev HTTPBizModalities
	if v.Bit(bizDimIsWriteVerb) || v.Bit(bizDimIsReadVerb) {
		ev |= BizModMethod
	}
	if v.Bit(bizDimHasPathMorpheme) || v.Bit(bizDimPathStaticExt) || p.biz.leadPathSegHash != 0 {
		ev |= BizModPath
	}
	if v.Bit(bizDimQueryKeyMorpheme) || (p.biz.queryKeyTotal > 0 && p.biz.firstKeyHash != 0) {
		ev |= BizModQuery
	}
	if v.Bit(bizDimBodyKeyMorpheme) || (p.biz.jsonKeyTotal > 0 && p.biz.firstKeyHash != 0) {
		ev |= BizModReqBody
	}
	if v.Bit(bizDimHasRPCOpHdr) || v.Bit(bizDimHasSigHdr) || v.Bit(bizDimHasDispatchOrHost) {
		ev |= BizModHeaders
	}
	if v.Bit(bizDimRespPresent) {
		ev |= BizModRespStatus
	}
	if v.Bit(bizDimHasRespMorpheme) {
		ev |= BizModRespBody
	}
	ev &= mods
	if ev == 0 {
		ev = mods & (BizModPath | BizModReqBody | BizModQuery)
	}

	return HTTPBusinessContext{
		Domain:               dom,
		Action:               act,
		CNName:               cnName,
		Confidence:           conf,
		Criticality:          crit,
		Modalities:           mods,
		Evidence:             ev,
		AppEncrypted:         appEnc,
		EncryptionKind:       encKind,
		EncryptionConfidence: encConf,
	}
}

// ClassifyHTTPExchangeBusiness extracts the unified HTTPBusinessContext from
// a raw HTTP request and optional raw HTTP response in a single pass.
func ClassifyHTTPExchangeBusiness(rawReq, rawResp []byte) HTTPBusinessContext {
	return DissectHTTP(rawReq, rawResp, FlowMeta{}).Business
}
