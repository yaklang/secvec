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

// Compiled bit indices for path / key / action-value business cues (0..54, fitting in single uint64).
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

	// Response-specific confirmation cues
	bizCueRespPayOK
	bizCueRespRefundOK
	bizCueRespAuthToken
	bizCueRespAIStream
	bizCueRespOrderOK
	bizCueRespAttachment
)

var bizPathLiteralMask = func() *ragel.LiteralMask {
	var specs []ragel.LiteralBit
	add := func(bit int, words ...string) {
		for _, w := range words {
			specs = append(specs, ragel.LiteralBit{Bit: bit, Text: w})
		}
	}
	// Payment & Fintech
	add(bizCuePay,
		"/pay/", "/pay?", "/payment", "/cashier", "/charge", "/prepay", "/unifyorder", "/unifiedorder",
		"/acquire", "/deduct", "/alipay", "/wxpay", "/wechatpay", "/stripe",
		"/pay/transactions", "/v3/pay/", "/checkout/pay", "zfsb", "zfsubmitted",
	)
	add(bizCueRefund, "/refund", "/chargeback", "/reversal", "/cancel_pay", "/cancel-pay", "/return_money", "/disputes", "tkapply")
	add(bizCueWithdraw,
		"/withdraw", "/payout", "/transfer", "/remit", "/disburse", "/cashout", "/cash-out", "/settlement",
		"/payroll", "/earning-records", "/salary", "/batch_payout", "/batch-payout",
		"gzdisburse", "pain.001", "pacs.008", "sepa-credit",
	)
	add(bizCueCallback,
		"/pay/notify", "/pay_notify", "/payment/notify", "/pay/callback", "/payment/callback",
		"/alipay/notify", "/wxpay/notify", "/stripe/webhook", "/notify_url", "/notify/callback",
	)
	add(bizCueCardBind,
		"/bindcard", "/bind-card", "/bind_card", "/bankcard", "/bank-card", "/bank_card",
		"/bank_accounts", "/bank-accounts", "/card/verify", "/card/bind", "/payment_methods", "/payment-methods",
		"/issuing/", "cardholders", "/setup_intents", "/sources", "/cards",
	)
	add(bizCueBill,
		"/bill", "/ledger", "/statement", "/reconcil", "reconciliation", "/transactions", "source_transactions",
		"/balance", "/wallet", "/account/log", "/tax/", "camt.053",
	)
	add(bizCueInvoice, "/invoice", "/fapiao", "/tax/bill", "/tax-invoice", "/e-invoice", "/einvoice", "fpissue")
	add(bizCueTradeOrder,
		"/orderbook", "/trade/order", "/trading/", "/brokerage", "/securities",
		"/positions", "/portfolio", "/quotes", "/market/order", "/quant/", "/v3/order",
	)
	add(bizCueSubAutodebit,
		"/subscriptions", "/subscription", "/mandate", "/autopay", "/auto-debit",
		"/auto_debit", "/direct-debit", "/direct_debit", "/recurring", "/pap/contract", "/papay/",
	)

	// IAM (Note: never bare `/passwd` which collides with `/etc/passwd` LFI probes!)
	add(bizCueLogin,
		"/login", "/signin", "/sign-in", "/sign_in", "/sso", "/cas/", "/authenticate", "/auth/session", "/v1/sessions",
		"/oauth2/authorize", "/oauth/authorize", "/auth/callback", "/oidc/", "/saml/", "/webauthn", "/passkey", "jscode2session",
	)
	add(bizCueRegister, "/register", "/signup", "/sign-up", "/sign_up", "/enroll", "/onboarding")
	add(bizCuePwdReset,
		"/password/reset", "/reset-password", "/reset_password", "/forgot-password", "/forgot_password",
		"/change-password", "/change_password", "/change_passwd", "/reset_passwd", "/password/change",
	)
	add(bizCueMFAOTP,
		"/mfa", "/2fa", "/totp", "/otp", "/sms/code", "/sms_code", "/send-code", "/send_code",
		"/verify-code", "/verify_code", "/captcha",
	)
	add(bizCueToken,
		"/oauth/token", "/oauth2/token", "/oauth2/grants", "/oauth/grants", "/token/refresh",
		"/refresh-token", "/refresh_token", "/token/exchange", "/apikey", "/api-key", "/sts/assume",
	)
	add(bizCuePrivilege,
		"/role", "/roles", "/permission", "/iam/policy", "/iam/grant", "/acl", "/privilege", "/rbac",
		"/organization/external_keys", "/organization/groups", "/organization/members", "/organization/invites", "/organization/projects/",
		"accesscontextmanager", "authconfigservice", "conditionevaluator", "iam.policy", "iam.gateway",
	)
	add(bizCueLogout,
		"/logout", "/signout", "/sign-out", "/sign_out", "/oauth/revoke", "/oauth2/revoke",
		"/token/revoke", "/auth/revoke", "/session/revoke", "/sessions/invalidate", "/session/logout",
		"/oauth2/sessions/", "/oauth/sessions/",
	)

	// Commerce & WMS Logistics
	add(bizCueCart, "/cart", "/basket", "/quote", "/pricing", "validatecart", "checkoutvalidator", "shoppingcart", "storefront")
	add(bizCueCheckout, "/checkout", "/place-order", "/place_order", "/submit-order", "/submit_order", "/buy")
	add(bizCueOrder, "/order/", "/orders", "/purchase", "/retail/order")
	add(bizCueCoupon, "/coupon", "/voucher", "/promo", "/promotion", "/redeem", "/seckill", "/flash-sale", "/campaign")
	add(bizCueLogistics,
		"/shipping", "/logistics", "/delivery", "/address", "/shipment", "/fulfill",
		"/inventory", "/warehouses", "/warehouse", "/stocks/", "/cycle-counts", "/locations/", "/waybill", "/wms/",
		"shippingservice", "addressservice", "postaladdress", "normalizeaddress",
	)

	// Account & KYC
	add(bizCueProfile, "/profile", "/account", "/user/info", "/userinfo", "/member", "/users/me", "/api/me", "/customer", "/contacts", "/subscribers/", "query_account")
	add(bizCueKYC, "/kyc", "/realname", "/real-name", "/real_name", "/identity/verify", "/idcard", "/ocr/id", "/session/restore", "getphonenumber")

	// AI Service
	add(bizCueAIChat,
		"/chat/completions", "/v1/messages", "/v1/responses", "/api/responses", "/responses/", "/completions",
		"/api/chat", "/v1/chat", "/ai/chat", "/generate", "/converse", "/llm/", "/aigc/", "/live/sessions/",
	)
	add(bizCueAIEmbed, "/embeddings", "/rerank", "/vector/", "/vector_stores/", "/rag/", "/knowledge/", "/retrieve")
	add(bizCueAITool, "/mcp", "/agents/", "/agent/", "/tool_call", "/tools/call", "/assistant", "/workflow/run", "/fine_tuning/", "/evals/", "/threads/")

	// Data & File
	add(bizCueUpload, "/upload", "/multipart", "/import", "/attachment", "/b2b/xml-import")
	add(bizCueDownload, "/download", "/files/", "/blob/", "/object/", "/artifact", "/reports/download")
	add(bizCueExport,
		"/export", "/backup", "/dump", "/report/download", "/reports/export", "/batch-export", "/batch_export",
		"/charts/", "/cubes/", "/dashboards/", "/bi/", "/chart/data",
	)

	// Content (excluding bare `/post` echo test path!)
	add(bizCueSearch, "/search", "/suggest", "/autocomplete", "/discover", "/directory/query", "/products/list", "/catalog", "/grading/rubrics", "threaddetail", "creatorsearch", "/boards?", "/items?", "/items/")
	add(bizCuePublish,
		"/comment", "/posts", "/blog/", "/community/", "/forum/", "/publish", "/article",
		"/reply", "/feedback", "/review", "/wiki/", "/cms/", "/templates/render", "/glossary/", "/bookmarks/",
	)

	// Admin, Cloud-Native & DevOps
	add(bizCueAdmin,
		"/admin", "/console", "/manage", "/backoffice", "/internal/", "/ops/",
		"/kubernetes/", "/deployments/", "/rollout", "/releases/", "/pipelines/", "/deploy", "/clusters/",
		"/actions/runners", "/silences/", "/namespaces/", "cicd", "pipeline", "finops",
		"validationbroker", "longrunning.operations", "deleteoperation", "/worker/tasks", "/topologies/",
	)
	add(bizCueConfig,
		"/config", "/settings", "/feature-flag", "/system/", "/preference", "/registry/images/", "/policy/config",
		"/v1/projects", "quotacontroller", "serviceusage", "contractservice", "validateidl",
		"webdav", "plist", "hibernate", "beans", "schemaevolution", "resourcecatalog", "idlcatalog", "getapispec", "checkcompatibility",
	)
	add(bizCueHealth,
		"/health", "/healthz", "/readyz", "/livez", "/metrics", "/ping",
		"/prometheus", "/promql", "/actuator/", "/telemetry", "/traces", "/monitors", "/audits", "/audit?", "/targets/",
		"metricdescriptor", "monitoredresource", "auditlog", "audittrail", "exportauditlogs", "observability", "/query_range",
		"sloaggregator", "bucketpercentile", "/frequency/events", "/cost-explorer", "openapi.json", "devicegroup",
	)

	// Integration
	add(bizCueWebhook, "/webhook", "/callback", "/hook/", "/hooks/", "/feeds/", "/advisories/push")
	add(bizCueRPCGateway,
		"/graphql", "/jsonrpc", "/rpc", "/gateway", "/router/rest", "/cgi-bin", "/bff/", "/soap/", "/realtime/dispatch",
		"/edge/dispatch", "/api/unified", "/svc/", "/ws/soap", "dubbo", "wsdl",
	)

	// Workflow, Collaboration & Booking
	add(bizCueTicketApproval,
		"/ticket", "/helpdesk", "/approval", "/approve", "/workorder", "/work-order",
		"/oa/", "/support/cases", "/incidents", "/incident/", "/clm/", "clausetemplate", "/provenance/",
	)
	add(bizCueNotificationSend,
		"/notify", "/notification", "/push/send", "/sms/send", "/email/send", "/mail/send", "/message/send", "/im/v1/messages",
	)
	add(bizCueBookingReserve,
		"/booking", "/reserve", "/reservation", "/appointment", "/schedule/slot",
		"/clinical/", "/ehr/", "/patients/", "/patient/", "/encounters", "encounterservice", "outpatient",
		"/prescriptions", "/hl7/", "/fhir/", "medicationrequest", "diagnosticreport", "medical_his",
	)

	m, err := ragel.CompileLiteralMask(specs)
	if err != nil {
		panic(err)
	}
	return m
}()

var bizActionValueLiteralMask = func() *ragel.LiteralMask {
	var specs []ragel.LiteralBit
	add := func(bit int, words ...string) {
		for _, w := range words {
			specs = append(specs, ragel.LiteralBit{Bit: bit, Text: w})
		}
	}
	add(bizCueRefund, "refund", "chargeback", "reversal", "trade.refund")
	add(bizCuePay, "pay_create", "precreate", "unifiedorder", "payment_intent", "trade.pay", "trade.create", "trade.page.pay", "alipay.trade.app.pay")
	add(bizCueWithdraw, "withdraw", "payout", "transfer", "trans.uni.transfer", "remit", "cashout", "payroll", "disburse")
	add(bizCueCallback, "payment.succeeded", "trade_status_sync", "pay_notify", "charge.succeeded", "transaction.success")
	add(bizCueCardBind, "bind_card", "bindcard", "card_verify", "setup_intent")
	add(bizCueBill, "bill.download", "query_balance", "account.log", "statement", "getledger", "ledgerbalance")
	add(bizCueInvoice, "issue_invoice", "create_invoice", "fapiao", "invoice.issue")
	add(bizCueTradeOrder, "place_trade", "submit_trade", "execute_order", "orderbook", "buy_stock", "sell_stock")
	add(bizCueSubAutodebit, "create_subscription", "auto_debit", "sign_mandate", "pap.contract")

	add(bizCueLogin, "login", "signin", "authenticate", "sso", "webauthn", "passkey")
	add(bizCueRegister, "register", "signup", "create_account")
	add(bizCuePwdReset, "reset_password", "change_password", "forgot_password")
	add(bizCueMFAOTP, "send_sms", "send_otp", "verify_otp", "verify_code", "mfa")
	add(bizCueToken, "refresh_token", "authorization_code", "client_credentials", "exchange_token", "jwt-bearer")
	add(bizCuePrivilege, "grant_role", "assign_role", "update_permission", "check_access")
	add(bizCueLogout, "logout", "signout", "revoke_token", "invalidate_session")

	add(bizCueCheckout, "create_order", "createorder", "submit_order", "submitorder", "checkout", "place_order")
	add(bizCueOrder, "query_order", "get_order", "getorder", "order_detail", "list_orders", "listorders")
	add(bizCueCart, "add_to_cart", "addtocart", "update_cart", "cart_quote")
	add(bizCueCoupon, "claim_coupon", "redeem_coupon", "apply_promo", "seckill")
	add(bizCueLogistics, "update_shipment", "query_waybill", "update_inventory", "warehouselock")

	add(bizCueKYC, "kyc_verify", "realname_auth", "id_verify", "ocr_idcard")
	add(bizCueProfile, "get_profile", "getprofile", "update_profile", "updateprofile")

	add(bizCueExport, "export", "bulk_download", "dump_report")
	add(bizCueAIChat, "chat.completion", "generate_content", "response.create")
	add(bizCueAITool, "tools/call", "prompts/get", "resources/read")

	add(bizCueTicketApproval, "create_ticket", "approve_request", "submit_approval", "reject_approval", "escalate_ticket", "ticket_approval", "clausetemplate")
	add(bizCueNotificationSend, "send_notification", "send_push", "send_email", "send_template_msg", "notification_send")
	add(bizCueBookingReserve, "book_appointment", "create_booking", "reserve_slot", "booking_reserve", "medical_his")
	add(bizCueHealth, "health_metrics", "querybucketpercentile", "devicegroup")
	add(bizCueConfig, "config_update", "checkcompatibility", "getapispec")
	add(bizCueAdmin, "admin_control", "deleteoperation", "acknowledgeviolation")
	add(bizCueSearch, "search_query", "creatorsearch", "threaddetail")
	add(bizCuePublish, "content_publish")
	add(bizCueUpload, "file_upload")
	add(bizCueDownload, "file_download")
	add(bizCueAIEmbed, "embedding_rag")
	add(bizCueRPCGateway, "__schema", "__type", "introspectionquery")

	m, err := ragel.CompileLiteralMask(specs)
	if err != nil {
		panic(err)
	}
	return m
}()

var bizKeyLiteralMask = func() *ragel.LiteralMask {
	var specs []ragel.LiteralBit
	add := func(bit int, words ...string) {
		for _, w := range words {
			specs = append(specs, ragel.LiteralBit{Bit: bit, Text: w})
		}
	}
	add(bizCueAmount, "amount", "total_fee", "total_amount", "pay_amount", "cent_amount", "price", "currency", "money", "txnamt", "totamt", "payamt", "totfee", "zfje")
	add(bizCueRefund, "refund_amount", "refund_fee", "refund_reason", "refund_id", "out_refund_no", "refund_no", "rfndamt", "rfndfee", "rfndrsn", "mchrfndno")
	add(bizCueWithdraw, "withdraw_amount", "payee", "beneficiary", "iban", "swift_code", "routing_number", "payout_id", "transfer_amount", "earningbatch", "allocationpercent", "salary", "wdamt", "xferamt", "payeeacct", "cdtragt", "dbtragt")
	add(bizCueTradeNo, "out_trade_no", "trade_no", "transaction_id", "txn_id", "payment_intent", "merchant_id", "mch_id", "appid", "mchordno", "chnltxnno", "txnseqid", "ddbh", "paychannel")
	add(bizCueCallback, "trade_status", "notify_id", "notify_type", "notify_time", "buyer_pay_amount", "receipt_amount")
	add(bizCueCardBind, "card_no", "card_number", "bank_card", "cvv", "cvc", "expiry", "cardholder", "account_sequence", "acctpanno", "panno", "bkcardno")
	add(bizCueBill, "bill_date", "bill_type", "ledger_id", "statement_id", "available_balance", "tax_year", "withholding")
	add(bizCueInvoice, "invoice_no", "invoice_amount", "invoice_type", "fapiao", "taxpayer_id", "tax_rate", "tax_amount", "invno", "invamt", "taxidno", "fpje", "nsrsbh")
	add(bizCueTradeOrder, "min_fill_ratio", "limit_price", "stop_price", "order_qty", "ticker", "symbol", "orderbook_id", "fill_price", "execution_type", "lmtpx", "ordqty", "minfillrt", "timeinforce")
	add(bizCueSubAutodebit, "mandate_token", "mandate_id", "auto_debit", "plan_id", "billing_cycle", "subscription_id")
	add(bizCueSign, "sign", "signature", "sign_type", "nonce_str")

	add(bizCueCredential, "password", "passwd", "pwd", "passcode", "pin_code", "loginpwd", "origpwd", "newloginpwd", "usrpass")
	add(bizCueLogin, "username", "login_id", "remember_me", "max_age_seconds", "auth_time", "response_mode", "authenticatordata", "clientdatajson", "usracct", "js_code")
	add(bizCueRegister, "invite_code", "confirm_password", "referral_code", "agree_terms")
	add(bizCuePwdReset, "old_password", "new_password", "reset_token")
	add(bizCueMFAOTP, "otp", "sms_code", "verify_code", "verification_code", "totp_code", "mfa_code", "captcha", "smsvfycd", "vfycode")
	add(bizCueToken, "grant_type", "refresh_token", "client_secret", "code_verifier", "access_token", "id_token", "rfrshtok", "acctok")
	add(bizCuePrivilege, "role_id", "permissions", "privilege", "is_admin", "policy_arn", "group_ids", "role_ids")
	add(bizCueLogout, "token_type_hint", "revoke_token", "logout_token", "all_devices", "grant_owner_uid")

	add(bizCueSKUQty, "sku_id", "product_id", "item_id", "goods_id", "quantity", "qty", "line_items", "skuno", "prodno", "buyqty")
	add(bizCueCart, "cart_id", "basket_id", "quotenumber", "quote_id")
	add(bizCueOrder, "order_id", "order_no", "order_sn", "order_status", "ordno")
	add(bizCueCheckout, "shipping_fee", "payment_method", "delivery_time")
	add(bizCueCoupon, "coupon_id", "coupon_code", "promo_code", "voucher_id", "discount_code", "activity_id")
	add(bizCueLogistics, "shipping_address", "receiver_phone", "consignee", "tracking_no", "waybill", "zipcode", "postal_code", "weight_kg", "stockstate", "fillrate", "facilityid", "batch_uuid", "shipment_id", "warehousebin", "recvaddr", "recvmobile", "waybillno")

	add(bizCueProfile, "nickname", "avatar_url", "bio", "birthday", "gender", "imsi")
	add(bizCueKYC, "id_card", "idcard", "cert_no", "passport_no", "business_license", "face_token", "real_name", "certidno", "custrealnm", "face_liveness", "passport_mrz")
	add(bizCuePIIField, "ssn", "social_security", "mobile", "phone_number", "id_number")

	add(bizCueAIPromptKey, "system_prompt", "max_tokens", "max_output_tokens", "temperature", "top_p", "response_format", "chatmsgs", "sysinstruct", "maxouttoks")
	add(bizCueAIChat, "prompt", "completion", "stop_sequences", "stream_options", "messages")
	add(bizCueAIEmbed, "embedding", "top_k", "collection_name", "knowledge_base_id", "rerank")
	add(bizCueAITool, "tools", "tool_choice", "tool_calls", "function_call", "mcp_session")

	add(bizCueExport, "export_format", "export_fields", "output_format", "limit_rows", "csv_delimiter", "export_mode", "query_dsl", "result_format", "expfmt", "outfmt", "maxrows")
	add(bizCueUpload, "upload_id", "part_number", "chunk_index", "multipart_upload", "attachment_type", "uploaded_at", "file_size")
	add(bizCueSearch, "keyword", "keywords", "search_text", "page_size", "sort_by", "filter_by", "creatorsearch", "srchtxt", "rubric_id")
	add(bizCuePublish, "article_body", "comment_text", "parent_comment_id", "markdown_body", "body_markup", "edited_at", "artcontent")
	add(bizCueConfig, "config_key", "config_value", "feature_flags", "prune_policy", "rate_limit", "registry_url", "xmlns:beans", "hibernate-mapping", "dubbo:service", "payloadtype", "env_template", "workspace_id", "rollout_percent", "retention_id", "eval_mode")
	add(bizCueAdmin, "rollout_action", "cluster_uuid", "cpu_limit", "build_number", "manifest", "pipeline_id", "namespace", "runner_token", "workflow_id")
	add(bizCueHealth, "promql", "step_seconds", "timeseries", "metric_name", "min_duration_ms", "scrape_interval")
	add(bizCueRPCGateway, "soap:body", "soapenv:body", "rss version", "<feed")

	add(bizCueTicketApproval, "ticket_id", "approval_id", "approve_status", "approver", "workorder_id", "escalation", "sla_deadline", "severity_level", "requester_id", "satisfaction_rating", "tktno", "aprvinstid", "aprvsts")
	add(bizCueNotificationSend, "template_code", "receivers", "recipient_list", "push_token", "sms_sign_name", "notification_channel")
	add(bizCueBookingReserve, "appointment_time", "slot_id", "doctor_id", "patient_id", "encounter_id", "diagnosis_code", "room_type", "check_in_date", "appttime", "patno", "docno")

	// Response body keys
	add(bizCueRespPayOK, "prepay_id", "pay_url", "code_url", "qr_code", "pay_sign")
	add(bizCueRespRefundOK, "refund_status", "refund_recv_accout", "refund_channel")
	add(bizCueRespAuthToken, "expires_in", "token_type", "session_token")
	add(bizCueRespAIStream, "choices", "finish_reason", "prompt_tokens", "completion_tokens", "output_tokens")
	add(bizCueRespOrderOK, "order_sn", "order_amount", "fulfillment_status")

	m, err := ragel.CompileLiteralMask(specs)
	if err != nil {
		panic(err)
	}
	return m
}()

var bizHostLiteralMask = func() *ragel.LiteralMask {
	var specs []ragel.LiteralBit
	add := func(bit int, words ...string) {
		for _, w := range words {
			specs = append(specs, ragel.LiteralBit{Bit: bit, Text: w})
		}
	}
	add(bizCuePay, "pay-gw.", "cashier.", "payment-api.", "acquirer.")
	add(bizCueWithdraw, "payroll.", "ledger.corebank", "treasury.", "settlement.")
	add(bizCueTradeOrder, "orderbook.", "brokerage.", "trading.")
	add(bizCueBill, "cloudbilling.", "billing.")
	add(bizCueLogin, "auth.identity", "sso.", "idp.")
	add(bizCuePrivilege, "iam-policy.", "rbac.")
	add(bizCueCart, "shop-bff.", "storefront.")
	add(bizCueLogistics, "wms.", "wms-core.", "fulfillment-rpc.", "logistics.", "cargo.")
	add(bizCueProfile, "revops-api.", "crm.")
	add(bizCueAIChat, "llm-gw.", "aigc.")
	add(bizCueExport, "bi-export.", "analytics-export.")
	add(bizCueSearch, "feed-bff.", "catalog.retail")
	add(bizCuePublish, "docs.cloud-workspace", "community.", "forum.")
	add(bizCueHealth, "slo-ingest.", "observability.", "telemetry-gw.", "siem-ingest.", "metrics.")
	add(bizCueConfig, "schema-registry.", "cmdb-rpc.", "type-store.")
	add(bizCueAdmin, "mq-ops.", "jobs-rpc.", "diagnostics.core")
	add(bizCueTicketApproval, "desk.support", "helpdesk.", "clm-bff.")
	add(bizCueBookingReserve, "his-bff.", "his-gateway.", "ehr-api.", "clinical-gql.", "hospital.")

	m, err := ragel.CompileLiteralMask(specs)
	if err != nil {
		panic(err)
	}
	return m
}()

func matchFoldLiteralMask(m *ragel.LiteralMask, raw []byte, decodePct bool) uint64 {
	n := len(raw)
	if n == 0 {
		return 0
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
		lo, _ := m.Matches(raw)
		return lo
	}
	var state uint16
	var acc uint64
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
		var lo uint64
		state, lo, _ = m.Step(state, c)
		acc |= lo
	}
	return acc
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

// httpBizAccum collects business evidence and application-layer encryption
// proofs in O(1) per field with zero heap allocations.
type httpBizAccum struct {
	pathBits           uint64
	hostBits           uint64
	queryKeyBits       uint64
	bodyKeyBits        uint64
	actionValBits      uint64
	respBits           uint64
	respStatus         uint16
	modalities         HTTPBizModalities
	pendingDispatchPar int32
	pendingDispatchLoc uint8 // 1=query, 2=form/json, 3=graphql-query
	pendingBizHdr      uint8 // 1=RPC operation header (X-Apollo-Operation-Name / SOAPAction / X-RPC-Method)
	numericAmountHit   bool
	isStaticExt        bool
	isContentPath      bool
	isGRPCPath         bool
	isNonRootPath      bool

	// Single-pass application-layer encryption state
	encObserved            uint16
	encKeyMask             uint32
	pendingEncHdr          uint8 // 0=none, 1=gateway, 2=national_sm
	encTransportCompressed bool
	encMediaOrMultipart    bool
	encHasHighEntropyCarry bool
	encHasEncTypeAES       bool
	encHasJWEIVOrTag       bool
	jsonKeyTotal           uint16
	opaqueWrapperCandidate bool
}

func hasStaticAssetExt(p []byte) bool {
	n := len(p)
	if n < 4 {
		return false
	}
	// Find last '.' after last '/'
	dot := -1
	for i := n - 1; i >= 0 && i >= n-8; i-- {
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
	}
	return false
}

func hasContentArticlePrefix(p []byte) bool {
	if len(p) < 6 || p[0] != '/' {
		return false
	}
	// Check top-level content/CMS/docs route prefixes where trailing slugs are article topics
	return sliceHasPrefixASCII(p, "/blog/") || sliceHasPrefixASCII(p, "/articles/") ||
		sliceHasPrefixASCII(p, "/article/") || sliceHasPrefixASCII(p, "/wiki/") ||
		sliceHasPrefixASCII(p, "/docs/") || sliceHasPrefixASCII(p, "/help/articles") ||
		sliceHasPrefixASCII(p, "/forum/") || sliceHasPrefixASCII(p, "/cms/articles") ||
		sliceHasPrefixASCII(p, "/news/")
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
				return false // more than 2 path segments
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
	return slash >= 5 && slash+2 <= n && dots >= 2 && p[slash+1] >= 'A' && p[slash+1] <= 'Z'
}

func isBizDispatchKey(name string) uint8 {
	n := len(name)
	if n < 2 || n > 20 {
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
		if eqFoldTrimJSONKey(name, "method") {
			return 2
		}
	case 'o':
		if eqFoldTrimJSONKey(name, "op") || eqFoldTrimJSONKey(name, "operation") || eqFoldTrimJSONKey(name, "operationname") {
			return 2
		}
	case 'q':
		if eqFoldTrimJSONKey(name, "query") {
			return 3 // GraphQL query string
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
}

func (b *httpBizAccum) observePath(pathBytes []byte) {
	if len(pathBytes) == 0 {
		return
	}
	b.modalities |= BizModPath
	if len(pathBytes) <= 1 {
		return
	}
	b.isNonRootPath = true
	if hasStaticAssetExt(pathBytes) {
		b.isStaticExt = true
		b.pathBits |= 1 << bizCueStatic
	}
	if hasContentArticlePrefix(pathBytes) {
		b.isContentPath = true
	}
	if isGRPCMethodPath(pathBytes) {
		b.isGRPCPath = true
		b.pathBits |= 1 << bizCueRPCGateway
	}
	b.pathBits |= matchFoldLiteralMask(bizPathLiteralMask, pathBytes, true)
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
			b.actionValBits |= matchFoldLiteralMask(bizActionValueLiteralMask, tv, false)
			b.actionValBits |= matchFoldLiteralMask(bizPathLiteralMask, tv, false) &^ (1 << bizCueRPCGateway)
			b.bodyKeyBits |= matchFoldLiteralMask(bizKeyLiteralMask, tv, false)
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
		if len(raw) >= 6 && len(raw) <= 128 {
			b.hostBits |= matchFoldLiteralMask(bizHostLiteralMask, raw, false)
		}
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
			if containsMIMEFoldASCII(raw, "application/grpc") {
				b.pathBits |= 1 << bizCueRPCGateway
			}
		}
		if containsMIMEFoldASCII(raw, "soap+xml") {
			b.pathBits |= 1 << bizCueRPCGateway
		}
	case plans.HeaderRPC, plans.HeaderConnect:
		b.pathBits |= 1 << bizCueRPCGateway
	case plans.HeaderSignature:
		b.bodyKeyBits |= 1 << bizCueSign
	case plans.HeaderAuth:
		tv := trimASCIISpaceBytes(raw)
		if len(tv) > 64 {
			// Skip optional "Bearer " prefix
			if len(tv) > 7 && eqFoldASCII(tv[:7], "bearer ") {
				tv = trimASCIISpaceBytes(tv[7:])
			}
			if isCompactJWEToken(tv) {
				b.encObserved |= encObservedJWE
			}
		}
	}
}

func (b *httpBizAccum) observeKey(loc ParamLocation, parent int32, name string, aliasBit int) {
	n := len(name)
	if n == 0 {
		return
	}
	if loc == LocQuery {
		b.modalities |= BizModQuery
	} else if loc == LocBody {
		b.modalities |= BizModReqBody
		b.jsonKeyTotal++
	}
	if aliasBit >= 0 && aliasBit < 64 {
		bit := uint64(1) << uint(aliasBit)
		if loc == LocQuery {
			b.queryKeyBits |= bit
		} else {
			b.bodyKeyBits |= bit
		}
	}
	if n >= 2 && n <= 64 {
		raw := unsafe.Slice(unsafe.StringData(name), n)
		if n >= 3 {
			lo := matchFoldLiteralMask(bizKeyLiteralMask, raw, loc == LocQuery)
			if lo != 0 {
				if loc == LocQuery {
					b.queryKeyBits |= lo
				} else {
					b.bodyKeyBits |= lo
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
		// On GET LocQuery, `query` is a search box parameter, not a GraphQL document
		if dk == 3 && loc == LocQuery {
			b.queryKeyBits |= 1 << bizCueSearch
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
			// GraphQL query document: stop before the first string-argument quote `"`/`'`
			// so attacker SQLi/XSS payloads inside GraphQL arguments never hijack business routing!
			limit := min(n, 256)
			for k := 0; k < limit; k++ {
				if raw[k] == '"' || raw[k] == '\'' {
					limit = k
					break
				}
			}
			sub := raw[:limit]
			b.actionValBits |= matchFoldLiteralMask(bizActionValueLiteralMask, sub, false)
			b.actionValBits |= matchFoldLiteralMask(bizPathLiteralMask, sub, false) &^ (1 << bizCueRPCGateway)
			b.bodyKeyBits |= matchFoldLiteralMask(bizKeyLiteralMask, sub, false)
		} else if n <= 128 {
			b.actionValBits |= matchFoldLiteralMask(bizActionValueLiteralMask, raw, loc == LocQuery)
		}
	}

	// 2. Numeric money confirmation for payment domain
	if !b.numericAmountHit && (b.queryKeyBits|b.bodyKeyBits)&(1<<bizCueAmount|1<<bizCueRefund|1<<bizCueWithdraw) != 0 &&
		len(keyName) >= 3 && len(keyName) <= 24 && isNumericOrMoneyText(raw) {
		kraw := unsafe.Slice(unsafe.StringData(keyName), len(keyName))
		lo := matchFoldLiteralMask(bizKeyLiteralMask, kraw, loc == LocQuery)
		if lo&(1<<bizCueAmount|1<<bizCueRefund|1<<bizCueWithdraw) != 0 {
			b.numericAmountHit = true
		}
	}

	// 3. Single-pass Application-Layer Encryption inspection on body values
	if loc == LocBody {
		// Compact 5-part JWE token inside JSON/Form value
		if n >= 64 && raw[0] == 'e' && raw[1] == 'y' && raw[2] == 'J' && isCompactJWEToken(raw) {
			b.encObserved |= encObservedJWE
			return
		}
		// Short algorithm indicator values (e.g. `"encrypt_type": "AES"`, `"algorithm": "AEAD_AES_256_GCM"`, `"alg": "SM2_SM4_SM3"`)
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
		// Ciphertext carrier verification (`ciphertext`, `encData`, `encrypt_data`, or encrypted `biz_content`)
		if n >= 44 && b.encKeyMask&(1<<encMetaKeyCipherCarrier|1<<encMetaKeyBizContent|1<<encMetaKeyJWEField) != 0 && len(keyName) >= 3 {
			kLo := matchFoldLiteralMask(bizEncMetaMask, unsafe.Slice(unsafe.StringData(keyName), len(keyName)), false)
			if kLo&(1<<encMetaKeyCipherCarrier) != 0 && raw[0] != '{' && raw[0] != '[' && isEncodedCiphertextBlob(raw, 32) {
				b.encHasHighEntropyCarry = true
			} else if kLo&(1<<encMetaKeyBizContent) != 0 && raw[0] != '{' && raw[0] != '[' && isEncodedCiphertextBlob(raw, 32) {
				b.encHasHighEntropyCarry = true
			}
		}
		// Opaque single-field wrapper JSON (`{"d": "<b64>"}` / `{"data": "<hex>"}` / `{"payload": "<b64>"}`)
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
	if tn < 16 {
		return
	}
	// 1. XML / SOAP business & envelope inspection
	if tv[0] == '<' {
		sub := tv[:min(tn, 512)]
		eLo := matchFoldLiteralMask(bizEncMetaMask, sub, false)
		if eLo&(1<<encMetaSOAPEnvelope) != 0 {
			b.pathBits |= 1 << bizCueRPCGateway
		}
		b.pathBits |= matchFoldLiteralMask(bizPathLiteralMask, sub, false)
		b.bodyKeyBits |= matchFoldLiteralMask(bizKeyLiteralMask, sub, false)
		return
	}
	// 1b. Raw GraphQL document (`Content-Type: application/graphql`: starts with `query `, `mutation `, `subscription `, or `{ `)
	if tv[0] == '{' || sliceHasPrefixASCII(tv, "query ") || sliceHasPrefixASCII(tv, "mutation ") || sliceHasPrefixASCII(tv, "subscription ") {
		if tv[0] != '{' || findByte(tv[:min(tn, 64)], ':') < 0 {
			b.pathBits |= 1 << bizCueRPCGateway
			limit := min(tn, 256)
			for k := 0; k < limit; k++ {
				if tv[k] == '"' || tv[k] == '\'' {
					limit = k
					break
				}
			}
			sub := tv[:limit]
			b.actionValBits |= matchFoldLiteralMask(bizActionValueLiteralMask, sub, false)
			b.actionValBits |= matchFoldLiteralMask(bizPathLiteralMask, sub, false) &^ (1 << bizCueRPCGateway)
			b.bodyKeyBits |= matchFoldLiteralMask(bizKeyLiteralMask, sub, false)
			return
		}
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
				return false // > 4 dots is not RFC 7516 compact JWE
			}
			dots[dotCnt] = i
			dotCnt++
		} else if !isB64URLChar(c) && c != '=' {
			return false
		}
	}
	if dotCnt != 4 {
		return false // 2 dots = 3-part JWS/JWT (signed, NOT encrypted!)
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
		// Allow chunked wire boundary (\r\n) once >= 36 cipher bytes (>= 72 hex chars) decoded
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
	// Gzip (1f 8b), Zstd (28 b5 2f fd), PNG (89 50 4e 47), JPEG (ff d8 ff),
	// GIF (47 49 46 38), PDF (25 50 44 46), ZIP (50 4b 03 04), ELF (7f 45 4c 46),
	// RIFF/WebP (52 49 46 46), Zlib (78 01/5e/9c/da), Java Ser (ac ed 00 05), gRPC frame (00 00 00)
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

// isUniformRandomBinary verifies that a decoded/raw byte sample exhibits
// cryptographic ciphertext statistics (high bytes >= 25%, non-whitespace control
// bytes >= 3%, invalid UTF-8, and high Shannon byte entropy) so UTF-8 prose,
// JSON cursors, source code, and structured binary headers never match.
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
	// 1. Hex ciphertext (>= 128 chars = >= 64 cipher bytes; chunked bodies may have odd wire length due to \r\n<size>\r\n)
	if n >= 128 && ((n&1) == 0 || findByte(raw[:min(n, 256)], '\r') >= 72) {
		var dec [96]byte
		if dn, ok := decodeHexPrefixInto(dec[:], raw); ok && dn >= 36 {
			if !hasKnownBinaryMagic(dec[:dn]) && isUniformRandomBinary(dec[:dn]) {
				return true
			}
		}
	}
	// 2. Base64 ciphertext (>= 88 chars = >= 66 cipher bytes, excluding 3-part JWTs with '.' and form `key=val`)
	if n >= 88 && findByte(raw[:min(n, 128)], '.') < 0 && findByte(raw[:min(n-4, 128)], '=') < 0 {
		// Verify tail is also Base64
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
	// Check structured JSON JWE serialization (`protected`/`encrypted_key` + `ciphertext` + `iv`/`tag`)
	if b.encKeyMask&(1<<encMetaKeyJWEField) != 0 && b.encKeyMask&(1<<encMetaKeyCipherCarrier) != 0 && b.encHasJWEIVOrTag {
		obs |= encObservedJWE
	}
	// Check structured JSON AEAD / hybrid envelope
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
	if code > 0 {
		b.modalities |= BizModRespStatus
		b.respStatus = uint16(code)
	}
}

func (b *httpBizAccum) observeResponseHeader(role ragel.Role, val []byte) {
	b.modalities |= BizModHeaders
	switch role {
	case plans.HeaderDisposition:
		b.respBits |= 1 << bizCueRespAttachment
	case plans.HeaderContentType:
		if containsMIMEFoldASCII(val, "text/event-stream") {
			b.respBits |= 1 << bizCueRespAIStream
		}
	case plans.HeaderChallenge:
		b.respBits |= 1 << bizCueLogin
	}
}

func (b *httpBizAccum) observeResponseKey(raw []byte) {
	if len(raw) == 0 {
		return
	}
	b.modalities |= BizModRespBody
	if len(raw) >= 3 && len(raw) <= 64 {
		b.respBits |= matchFoldLiteralMask(bizKeyLiteralMask, raw, false)
	}
}

type bizActionSpec struct {
	domain      HTTPBizDomain
	action      HTTPBizAction
	cnName      string
	criticality uint8
	writePref   int8 // +1 = prefers POST/PUT/PATCH/DELETE, -1 = prefers GET/HEAD, 0 = neutral
	pathMask    uint64
	strongKey   uint64
	supportKey  uint64
	actValMask  uint64
	respMask    uint64
}

var bizActionCatalog = [...]bizActionSpec{
	// 1. Payment, Settlement & Fintech
	{
		domain: BizDomainPayment, action: BizActRefund, cnName: "支付系统·退款/冲正", criticality: 4, writePref: 1,
		pathMask:   1 << bizCueRefund,
		strongKey:  1 << bizCueRefund,
		supportKey: (1 << bizCueAmount) | (1 << bizCueTradeNo) | (1 << bizCueOrder) | (1 << bizCueSign),
		actValMask: 1 << bizCueRefund,
		respMask:   (1 << bizCueRespRefundOK) | (1 << bizCueRefund),
	},
	{
		domain: BizDomainPayment, action: BizActPayCallback, cnName: "支付系统·异步回调验签", criticality: 4, writePref: 1,
		pathMask:   1 << bizCueCallback,
		strongKey:  1 << bizCueCallback,
		supportKey: (1 << bizCueTradeNo) | (1 << bizCueSign) | (1 << bizCueAmount),
		actValMask: 1 << bizCueCallback,
	},
	{
		domain: BizDomainPayment, action: BizActWithdrawTransfer, cnName: "支付系统·提现/转账代付", criticality: 4, writePref: 1,
		pathMask:   1 << bizCueWithdraw,
		strongKey:  1 << bizCueWithdraw,
		supportKey: (1 << bizCueAmount) | (1 << bizCueCardBind) | (1 << bizCueTradeNo) | (1 << bizCueSign),
		actValMask: 1 << bizCueWithdraw,
		respMask:   1 << bizCueWithdraw,
	},
	{
		domain: BizDomainPayment, action: BizActCardBindVerify, cnName: "支付系统·绑卡/四要素鉴权", criticality: 4, writePref: 1,
		pathMask:   1 << bizCueCardBind,
		strongKey:  1 << bizCueCardBind,
		supportKey: (1 << bizCueKYC) | (1 << bizCuePIIField) | (1 << bizCueMFAOTP),
		actValMask: 1 << bizCueCardBind,
		respMask:   1 << bizCueCardBind,
	},
	{
		domain: BizDomainPayment, action: BizActInvoiceIssue, cnName: "支付系统·电子发票开具", criticality: 3, writePref: 1,
		pathMask:   1 << bizCueInvoice,
		strongKey:  1 << bizCueInvoice,
		supportKey: (1 << bizCueAmount) | (1 << bizCueOrder),
		actValMask: 1 << bizCueInvoice,
		respMask:   1 << bizCueInvoice,
	},
	{
		domain: BizDomainPayment, action: BizActTradeOrder, cnName: "支付金融·证券与撮合交易委托", criticality: 4, writePref: 0,
		pathMask:   1 << bizCueTradeOrder,
		strongKey:  1 << bizCueTradeOrder,
		supportKey: (1 << bizCueAmount) | (1 << bizCueSKUQty),
		actValMask: 1 << bizCueTradeOrder,
		respMask:   1 << bizCueTradeOrder,
	},
	{
		domain: BizDomainPayment, action: BizActSubscriptionAutodebit, cnName: "支付金融·签约代扣/订阅计费", criticality: 4, writePref: 1,
		pathMask:   1 << bizCueSubAutodebit,
		strongKey:  1 << bizCueSubAutodebit,
		supportKey: (1 << bizCueAmount) | (1 << bizCueCardBind),
		actValMask: 1 << bizCueSubAutodebit,
		respMask:   1 << bizCueSubAutodebit,
	},
	{
		domain: BizDomainPayment, action: BizActPayCreate, cnName: "支付系统·收银下单/扣款", criticality: 4, writePref: 1,
		pathMask:   1 << bizCuePay,
		strongKey:  (1 << bizCueTradeNo) | (1 << bizCueRespPayOK),
		supportKey: (1 << bizCueAmount) | (1 << bizCueSign) | (1 << bizCueOrder),
		actValMask: 1 << bizCuePay,
		respMask:   (1 << bizCueRespPayOK) | (1 << bizCueTradeNo),
	},
	{
		domain: BizDomainPayment, action: BizActBillQuery, cnName: "支付系统·账单/流水查询", criticality: 3, writePref: -1,
		pathMask:   1 << bizCueBill,
		strongKey:  1 << bizCueBill,
		supportKey: (1 << bizCueTradeNo) | (1 << bizCueAmount),
		actValMask: 1 << bizCueBill,
		respMask:   1 << bizCueBill,
	},

	// 2. IAM
	{
		domain: BizDomainIAM, action: BizActLogoutRevoke, cnName: "身份认证·登出与会话吊销", criticality: 3, writePref: 1,
		pathMask:   1 << bizCueLogout,
		strongKey:  1 << bizCueLogout,
		supportKey: 1 << bizCueToken,
		actValMask: 1 << bizCueLogout,
	},
	{
		domain: BizDomainIAM, action: BizActPasswordReset, cnName: "身份认证·密码重置/修改", criticality: 4, writePref: 1,
		pathMask:   1 << bizCuePwdReset,
		strongKey:  1 << bizCuePwdReset,
		supportKey: (1 << bizCueCredential) | (1 << bizCueMFAOTP),
		actValMask: 1 << bizCuePwdReset,
	},
	{
		domain: BizDomainIAM, action: BizActMFAOTP, cnName: "身份认证·短信验证码/MFA", criticality: 3, writePref: 1,
		pathMask:   1 << bizCueMFAOTP,
		strongKey:  1 << bizCueMFAOTP,
		supportKey: (1 << bizCuePIIField) | (1 << bizCueLogin),
		actValMask: 1 << bizCueMFAOTP,
	},
	{
		domain: BizDomainIAM, action: BizActTokenExchange, cnName: "身份认证·令牌换取/刷新", criticality: 4, writePref: 1,
		pathMask:   1 << bizCueToken,
		strongKey:  1 << bizCueToken,
		supportKey: 1 << bizCueCredential,
		actValMask: 1 << bizCueToken,
		respMask:   (1 << bizCueRespAuthToken) | (1 << bizCueToken),
	},
	{
		domain: BizDomainIAM, action: BizActRegister, cnName: "身份认证·账号注册", criticality: 3, writePref: 1,
		pathMask:   1 << bizCueRegister,
		strongKey:  1 << bizCueRegister,
		supportKey: (1 << bizCueCredential) | (1 << bizCueLogin) | (1 << bizCueMFAOTP),
		actValMask: 1 << bizCueRegister,
	},
	{
		domain: BizDomainIAM, action: BizActPrivilegeManage, cnName: "身份认证·权限/角色管理", criticality: 4, writePref: 1,
		pathMask:   1 << bizCuePrivilege,
		strongKey:  1 << bizCuePrivilege,
		supportKey: 1 << bizCueAdmin,
		actValMask: 1 << bizCuePrivilege,
	},
	{
		domain: BizDomainIAM, action: BizActLoginSSO, cnName: "身份认证·用户登录/SSO", criticality: 4, writePref: 1,
		pathMask:   1 << bizCueLogin,
		strongKey:  (1 << bizCueLogin) | (1 << bizCueCredential),
		supportKey: 1 << bizCueToken,
		actValMask: 1 << bizCueLogin,
		respMask:   (1 << bizCueRespAuthToken) | (1 << bizCueLogin),
	},

	// 3. Commerce & WMS Logistics
	{
		domain: BizDomainCommerce, action: BizActCouponPromo, cnName: "电商交易·优惠券/营销活动", criticality: 3, writePref: 1,
		pathMask:   1 << bizCueCoupon,
		strongKey:  1 << bizCueCoupon,
		supportKey: (1 << bizCueOrder) | (1 << bizCueSKUQty),
		actValMask: 1 << bizCueCoupon,
	},
	{
		domain: BizDomainCommerce, action: BizActCartQuote, cnName: "电商交易·购物车/询价", criticality: 2, writePref: 0,
		pathMask:   1 << bizCueCart,
		strongKey:  1 << bizCueCart,
		supportKey: (1 << bizCueSKUQty) | (1 << bizCueAmount),
		actValMask: 1 << bizCueCart,
	},
	{
		domain: BizDomainCommerce, action: BizActShippingLogistics, cnName: "电商交易·仓储库存与物流履约", criticality: 2, writePref: 0,
		pathMask:   1 << bizCueLogistics,
		strongKey:  1 << bizCueLogistics,
		supportKey: (1 << bizCueOrder) | (1 << bizCuePIIField),
		actValMask: 1 << bizCueLogistics,
	},
	{
		domain: BizDomainCommerce, action: BizActOrderCheckout, cnName: "电商交易·提交订单/结算", criticality: 3, writePref: 1,
		pathMask:   1 << bizCueCheckout,
		strongKey:  (1 << bizCueCheckout) | (1 << bizCueSKUQty),
		supportKey: (1 << bizCueOrder) | (1 << bizCueAmount) | (1 << bizCueLogistics) | (1 << bizCueCoupon),
		actValMask: 1 << bizCueCheckout,
		respMask:   1 << bizCueRespOrderOK,
	},
	{
		domain: BizDomainCommerce, action: BizActOrderQuery, cnName: "电商交易·订单查询", criticality: 2, writePref: -1,
		pathMask:   1 << bizCueOrder,
		strongKey:  1 << bizCueOrder,
		supportKey: 1 << bizCueSearch,
		actValMask: 1 << bizCueOrder,
		respMask:   1 << bizCueRespOrderOK,
	},

	// 4. Account & KYC
	{
		domain: BizDomainAccount, action: BizActKYCVerify, cnName: "客户档案·实名认证/KYC", criticality: 4, writePref: 1,
		pathMask:   1 << bizCueKYC,
		strongKey:  1 << bizCueKYC,
		supportKey: 1 << bizCuePIIField,
		actValMask: 1 << bizCueKYC,
	},
	{
		domain: BizDomainAccount, action: BizActProfileUpdate, cnName: "客户档案·资料修改", criticality: 3, writePref: 1,
		pathMask:   1 << bizCueProfile,
		strongKey:  1 << bizCueProfile,
		supportKey: 1 << bizCuePIIField,
		actValMask: 1 << bizCueProfile,
	},
	{
		domain: BizDomainAccount, action: BizActProfileRead, cnName: "客户档案·个人信息查询", criticality: 3, writePref: -1,
		pathMask:   1 << bizCueProfile,
		strongKey:  (1 << bizCueProfile) | (1 << bizCuePIIField),
		actValMask: 1 << bizCueProfile,
		respMask:   (1 << bizCueKYC) | (1 << bizCuePIIField),
	},

	// 5. AI Service
	{
		domain: BizDomainAIService, action: BizActAgentToolCall, cnName: "AI服务·智能体工具/MCP调用", criticality: 4, writePref: 1,
		pathMask:   1 << bizCueAITool,
		strongKey:  1 << bizCueAITool,
		supportKey: 1 << bizCueAIPromptKey,
		actValMask: 1 << bizCueAITool,
	},
	{
		domain: BizDomainAIService, action: BizActEmbeddingRAG, cnName: "AI服务·向量/知识库检索", criticality: 2, writePref: 1,
		pathMask:  1 << bizCueAIEmbed,
		strongKey: 1 << bizCueAIEmbed,
	},
	{
		domain: BizDomainAIService, action: BizActChatCompletion, cnName: "AI服务·大模型对话推理", criticality: 3, writePref: 1,
		pathMask:   1 << bizCueAIChat,
		strongKey:  1 << bizCueAIPromptKey,
		supportKey: 1 << bizCueAIChat,
		actValMask: 1 << bizCueAIChat,
		respMask:   1 << bizCueRespAIStream,
	},

	// 6. Data & File
	{
		domain: BizDomainDataFile, action: BizActBulkExport, cnName: "数据文件·批量导出/BI报表", criticality: 4, writePref: 0,
		pathMask:   1 << bizCueExport,
		strongKey:  1 << bizCueExport,
		actValMask: 1 << bizCueExport,
		respMask:   1 << bizCueRespAttachment,
	},
	{
		domain: BizDomainDataFile, action: BizActFileUpload, cnName: "数据文件·文件附件上传", criticality: 3, writePref: 1,
		pathMask:  1 << bizCueUpload,
		strongKey: 1 << bizCueUpload,
	},
	{
		domain: BizDomainDataFile, action: BizActFileDownload, cnName: "数据文件·文件制品下载", criticality: 2, writePref: -1,
		pathMask: 1 << bizCueDownload,
		respMask: 1 << bizCueRespAttachment,
	},

	// 7. Admin, Cloud-Native & DevOps
	{
		domain: BizDomainAdminOps, action: BizActConfigUpdate, cnName: "运维后台·系统配置变更", criticality: 4, writePref: 1,
		pathMask:   1 << bizCueConfig,
		strongKey:  1 << bizCueConfig,
		supportKey: 1 << bizCueAdmin,
	},
	{
		domain: BizDomainAdminOps, action: BizActHealthMetrics, cnName: "运维后台·健康监控与遥测探针", criticality: 1, writePref: -1,
		pathMask:  1 << bizCueHealth,
		strongKey: 1 << bizCueHealth,
	},
	{
		domain: BizDomainAdminOps, action: BizActAdminControl, cnName: "运维后台·管理控制与发布操作", criticality: 4, writePref: 0,
		pathMask:  1 << bizCueAdmin,
		strongKey: 1 << bizCueAdmin,
	},

	// 8. Content
	{
		domain: BizDomainContent, action: BizActSearchQuery, cnName: "内容服务·搜索与列表查询", criticality: 1, writePref: -1,
		pathMask:  1 << bizCueSearch,
		strongKey: 1 << bizCueSearch,
	},
	{
		domain: BizDomainContent, action: BizActContentPublish, cnName: "内容服务·内容发布与评论", criticality: 2, writePref: 1,
		pathMask:  1 << bizCuePublish,
		strongKey: 1 << bizCuePublish,
	},

	// 9. Workflow, Collaboration & Booking
	{
		domain: BizDomainWorkflowCollab, action: BizActTicketApproval, cnName: "协同办公·工单与OA审批", criticality: 3, writePref: 1,
		pathMask:   1 << bizCueTicketApproval,
		strongKey:  1 << bizCueTicketApproval,
		actValMask: 1 << bizCueTicketApproval,
	},
	{
		domain: BizDomainWorkflowCollab, action: BizActNotificationSend, cnName: "协同办公·消息通知触达", criticality: 2, writePref: 1,
		pathMask:   1 << bizCueNotificationSend,
		strongKey:  1 << bizCueNotificationSend,
		actValMask: 1 << bizCueNotificationSend,
	},
	{
		domain: BizDomainWorkflowCollab, action: BizActBookingReserve, cnName: "协同办公·预约挂号与预订", criticality: 3, writePref: 0,
		pathMask:   1 << bizCueBookingReserve,
		strongKey:  1 << bizCueBookingReserve,
		actValMask: 1 << bizCueBookingReserve,
	},

	// 10. Integration
	{
		domain: BizDomainIntegration, action: BizActWebhookNotify, cnName: "开放集成·Webhook事件回调", criticality: 3, writePref: 1,
		pathMask:   1 << bizCueWebhook,
		supportKey: 1 << bizCueSign,
	},
	{
		domain: BizDomainIntegration, action: BizActRPCGateway, cnName: "开放集成·统一网关/gRPC/SOAP", criticality: 3, writePref: 1,
		pathMask:   1 << bizCueRPCGateway,
		actValMask: 1 << bizCueRPCGateway,
	},
}

func (p *httpProtocolFacts) finalizeBusinessContext() HTTPBusinessContext {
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

	pathBits := b.pathBits
	if reqEv.path.staticExt || b.isStaticExt {
		pathBits |= 1 << bizCueStatic
	}
	if reqEv.path.bulkExport || respEv.export {
		pathBits |= 1 << bizCueExport
	}
	if isUpload {
		pathBits |= 1 << bizCueUpload
	}

	// Decoy Guard 1: Top-level CMS/blog/wiki/forum article paths keep content routing
	// even when the article URL slug mentions payment/login/refund topics.
	if b.isContentPath {
		pathBits = (pathBits & ((1 << bizCuePublish) | (1 << bizCueSearch) | (1 << bizCueStatic))) | (1 << bizCuePublish)
	}

	isWrite := reqEv.method == plans.MethodPost || reqEv.method == plans.MethodPut ||
		reqEv.method == plans.MethodPatch || reqEv.method == plans.MethodDelete ||
		p.method == "POST" || p.method == "PUT" || p.method == "PATCH" || p.method == "DELETE"
	isRead := !isWrite && (reqEv.method == plans.MethodRead || p.method == "GET" || p.method == "HEAD")

	// Decoy Guard 2: Static frontend assets (.js/.css/.png/.woff2) always resolve to StaticAsset
	// on GET/HEAD even when bundle filenames contain words like `payment-login.chunk.js`.
	if isRead && (reqEv.path.staticExt || b.isStaticExt) && (b.bodyKeyBits|b.actionValBits) == 0 {
		return HTTPBusinessContext{
			Domain:               BizDomainContent,
			Action:               BizActStaticAsset,
			CNName:               "内容服务·静态前端资源",
			Confidence:           0.95,
			Criticality:          1,
			Modalities:           mods,
			Evidence:             BizModMethod | BizModPath,
			AppEncrypted:         appEnc,
			EncryptionKind:       encKind,
			EncryptionConfidence: encConf,
		}
	}

	allKeyBits := b.queryKeyBits | b.bodyKeyBits
	hostBits := b.hostBits
	if !b.isNonRootPath || b.isStaticExt || b.isContentPath {
		hostBits = 0
	}
	if (pathBits | hostBits | allKeyBits | b.actionValBits | b.respBits) == 0 {
		return HTTPBusinessContext{
			Modalities:           mods,
			AppEncrypted:         appEnc,
			EncryptionKind:       encKind,
			EncryptionConfidence: encConf,
		}
	}

	// Specific payment sub-actions suppress generic `/pay` prefix; note that `/pay/transactions` on POST
	// is WeChat Pay V3 payment creation (not GET bill_query), so bizCueBill only suppresses bizCuePay on read!
	specificPayMask := uint64((1 << bizCueRefund) | (1 << bizCueCallback) |
		(1 << bizCueWithdraw) | (1 << bizCueCardBind) | (1 << bizCueInvoice) |
		(1 << bizCueTradeOrder) | (1 << bizCueSubAutodebit))
	if isRead {
		specificPayMask |= 1 << bizCueBill
	}
	hasSpecificPayOp := (pathBits|allKeyBits|b.actionValBits)&specificPayMask != 0 && b.respBits&(1<<bizCueRespPayOK) == 0
	hasTradeOrderCue := (pathBits|hostBits|allKeyBits|b.actionValBits)&(1<<bizCueTradeOrder) != 0
	isDelete := reqEv.method == plans.MethodDelete || p.method == "DELETE"
	hasLogoutCue := (pathBits|allKeyBits|b.actionValBits)&(1<<bizCueLogout) != 0 ||
		(isDelete && pathBits&((1<<bizCueToken)|(1<<bizCueLogin)) != 0)
	if isDelete && pathBits&((1<<bizCueToken)|(1<<bizCueLogin)) != 0 {
		pathBits |= 1 << bizCueLogout
	}
	isRPCEnvelope := pathBits&(1<<bizCueRPCGateway) != 0

	bestIdx := -1
	bestScore := int32(0)
	var bestEv HTTPBizModalities

	for i := range bizActionCatalog {
		sp := &bizActionCatalog[i]
		var score int32
		var ev HTTPBizModalities

		effPathBits := pathBits
		effKeyBits := allKeyBits
		if sp.action == BizActPayCreate && hasSpecificPayOp {
			effPathBits &^= 1 << bizCuePay
		}
		if sp.domain == BizDomainAccount && pathBits&(1<<bizCueCardBind) != 0 {
			effPathBits &^= 1 << bizCueProfile
		}
		// Securities `/orderbook/orders/...` is financial trade_order, not e-commerce order_checkout/order_query or payout
		if hasTradeOrderCue {
			if sp.domain == BizDomainCommerce && (sp.action == BizActOrderCheckout || sp.action == BizActOrderQuery) {
				effPathBits &^= 1 << bizCueOrder
				effKeyBits &^= (1 << bizCueSKUQty) | (1 << bizCueOrder)
			}
			if sp.action == BizActWithdrawTransfer && pathBits&(1<<bizCueWithdraw) == 0 {
				effKeyBits &^= 1 << bizCueWithdraw
			}
			if sp.action == BizActBillQuery && pathBits&(1<<bizCueBill) == 0 {
				effKeyBits &^= 1 << bizCueBill
			}
		}
		// Session logout / OAuth token revocation suppresses token_exchange on `refresh_token`/`token` fields
		if hasLogoutCue && (sp.action == BizActTokenExchange || sp.action == BizActLoginSSO) {
			effPathBits &^= (1 << bizCueToken) | (1 << bizCueLogin)
			effKeyBits &^= (1 << bizCueToken) | (1 << bizCueLogin)
		}
		if effPathBits&sp.pathMask != 0 {
			if sp.action == BizActRPCGateway {
				score += 36
			} else if sp.domain == BizDomainIntegration || sp.action == BizActAdminControl {
				score += 38
			} else {
				score += 62
			}
			ev |= BizModPath
		}
		if b.actionValBits&sp.actValMask != 0 {
			score += 74
			if b.pendingDispatchLoc == 1 {
				ev |= BizModQuery
			} else {
				ev |= BizModReqBody
			}
		}
		if effKeyBits&sp.strongKey != 0 {
			cnt := int32(bits.OnesCount64(effKeyBits & sp.strongKey))
			score += 44 + min(cnt-1, 2)*14
			if b.queryKeyBits&effKeyBits&sp.strongKey != 0 {
				ev |= BizModQuery
			}
			if b.bodyKeyBits&effKeyBits&sp.strongKey != 0 {
				ev |= BizModReqBody
			}
		}
		if effKeyBits&sp.supportKey != 0 && (score > 0 || isRPCEnvelope || hostBits&sp.pathMask != 0 || bits.OnesCount64(effKeyBits&sp.supportKey) >= 2) {
			cnt := int32(bits.OnesCount64(effKeyBits & sp.supportKey))
			score += min(cnt, 3) * 16
			if b.queryKeyBits&effKeyBits&sp.supportKey != 0 {
				ev |= BizModQuery
			}
			if b.bodyKeyBits&effKeyBits&sp.supportKey != 0 {
				ev |= BizModReqBody
			}
		}
		// Microservice Host authority cue breaks ties on opaque RPC/BFF gateways and non-trivial service routes
		if hostBits&sp.pathMask != 0 && sp.domain != BizDomainIntegration &&
			(isRPCEnvelope || score > 0 || len(p.reqPath) >= 5) {
			if isRPCEnvelope || pathBits == 0 {
				score += 34
			} else {
				score += 18
			}
			ev |= BizModHeaders
		}
		// Decoy Guard 3: Explicit search endpoint (`GET /.../search?keyword=...`) gets read-search synergy
		if sp.action == BizActSearchQuery && isRead && pathBits&(1<<bizCueSearch) != 0 && b.queryKeyBits&(1<<bizCueSearch) != 0 {
			score += 24
		}
		if b.numericAmountHit && sp.domain == BizDomainPayment && score > 0 {
			score += 10
		}
		if b.respBits&sp.respMask != 0 {
			score += 32
			ev |= BizModRespBody
		}
		if score == 0 {
			continue
		}
		if sp.writePref > 0 {
			if isWrite && sp.action != BizActRPCGateway {
				score += 12
				ev |= BizModMethod
			} else if isRead && !isRPCEnvelope && sp.action != BizActRefund && sp.action != BizActLoginSSO && sp.action != BizActMFAOTP && sp.action != BizActLogoutRevoke {
				score -= 8
			}
		} else if sp.writePref < 0 {
			if isRead {
				score += 12
				ev |= BizModMethod
			} else if isWrite && !isRPCEnvelope && sp.action == BizActOrderQuery {
				if pathBits&(1<<bizCueOrder) != 0 && b.actionValBits&(1<<bizCueOrder) == 0 && !hasTradeOrderCue {
					score -= 18
				}
			}
		}
		// Give concrete inner business domain priority over generic RPC/BFF gateway wrapper
		if isRPCEnvelope && sp.domain != BizDomainIntegration && score > 0 &&
			(effKeyBits&(sp.strongKey|sp.supportKey) != 0 || b.actionValBits&sp.actValMask != 0 || hostBits&sp.pathMask != 0) {
			score += 12
		}
		status := int(b.respStatus)
		if status == 0 {
			status = respEv.status
		}
		if status >= 200 && status < 300 {
			score += 6
			ev |= BizModRespStatus
		} else if (status == 401 || status == 403) && sp.domain == BizDomainIAM {
			score += 8
			ev |= BizModRespStatus
		}

		if score > bestScore {
			bestScore = score
			bestIdx = i
			bestEv = ev
		}
	}

	// Special promotion: POST /orders with write verb & no query/trade action prefers OrderCheckout over OrderQuery
	if bestIdx >= 0 && bizActionCatalog[bestIdx].action == BizActOrderQuery && isWrite &&
		b.actionValBits&(1<<bizCueOrder) == 0 && !hasTradeOrderCue {
		for i := range bizActionCatalog {
			if bizActionCatalog[i].action == BizActOrderCheckout {
				bestIdx = i
				bestScore += 16
				bestEv |= BizModMethod
				break
			}
		}
	}

	if bestIdx < 0 || bestScore < 32 {
		return HTTPBusinessContext{
			Modalities:           mods,
			AppEncrypted:         appEnc,
			EncryptionKind:       encKind,
			EncryptionConfidence: encConf,
		}
	}

	denom := float32(95.0)
	if mods&(BizModReqBody|BizModRespBody) != 0 {
		denom = 115.0
	}
	conf := float32(bestScore) / denom
	if conf > 0.99 {
		conf = 0.99
	}
	if conf < 0.30 {
		return HTTPBusinessContext{
			Modalities:           mods,
			AppEncrypted:         appEnc,
			EncryptionKind:       encKind,
			EncryptionConfidence: encConf,
		}
	}
	win := &bizActionCatalog[bestIdx]
	return HTTPBusinessContext{
		Domain:               win.domain,
		Action:               win.action,
		CNName:               win.cnName,
		Confidence:           conf,
		Criticality:          win.criticality,
		Modalities:           mods,
		Evidence:             bestEv,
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
