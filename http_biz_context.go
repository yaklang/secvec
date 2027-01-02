package secvec

import (
	"math/bits"
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// HTTPBizDomain identifies the high-level business system or functional plane
// targeted by an HTTP request, response transaction, or access-log entry.
type HTTPBizDomain string

const (
	BizDomainUnknown     HTTPBizDomain = ""
	BizDomainPayment     HTTPBizDomain = "payment"     // 支付与资金清结算系统
	BizDomainIAM         HTTPBizDomain = "iam"         // 身份认证与权限中心
	BizDomainCommerce    HTTPBizDomain = "commerce"    // 电商交易、订单与营销履约
	BizDomainAccount     HTTPBizDomain = "account"     // 用户账户与客户实名档案
	BizDomainAIService   HTTPBizDomain = "ai_service"  // 大模型推理与智能体服务
	BizDomainDataFile    HTTPBizDomain = "data_file"   // 文件存储传输与批量数据报表
	BizDomainContent     HTTPBizDomain = "content"     // 内容检索、发布与前端资源
	BizDomainAdminOps    HTTPBizDomain = "admin_ops"   // 运维管理后台与系统配置中心
	BizDomainIntegration HTTPBizDomain = "integration" // 开放网关、RPC 与 Webhook 集成
)

// HTTPBizAction identifies the specific business action within an HTTPBizDomain.
type HTTPBizAction string

const (
	BizActUnknown HTTPBizAction = ""

	// Payment & Settlement actions
	BizActPayCreate        HTTPBizAction = "pay_create"        // 收银下单 / 发起扣款支付
	BizActPayCallback      HTTPBizAction = "pay_callback"      // 三方支付异步通知 / 回调验签
	BizActRefund           HTTPBizAction = "refund"            // 申请退款 / 交易冲正逆向
	BizActWithdrawTransfer HTTPBizAction = "withdraw_transfer" // 提现 / 转账 / 代付打款
	BizActCardBindVerify   HTTPBizAction = "card_bind_verify"  // 银行卡绑定 / 四要素鉴权
	BizActBillQuery        HTTPBizAction = "bill_query"        // 账单 / 资金流水 / 对账查询

	// Identity & Access Management (IAM) actions
	BizActLoginSSO        HTTPBizAction = "login_sso"        // 账号登录 / OAuth / SSO 认证
	BizActRegister        HTTPBizAction = "register"         // 账号注册 / 开户激活
	BizActPasswordReset   HTTPBizAction = "password_reset"   // 密码修改 / 找回重置
	BizActMFAOTP          HTTPBizAction = "mfa_otp"          // 短信验证码 / MFA 多因素核验
	BizActTokenExchange   HTTPBizAction = "token_exchange"   // 令牌刷新 / API Key 换取
	BizActPrivilegeManage HTTPBizAction = "privilege_manage" // 角色分配 / 权限策略变更

	// E-Commerce & Order Fulfillment actions
	BizActCartQuote         HTTPBizAction = "cart_quote"         // 购物车变更 / 价格试算
	BizActOrderCheckout     HTTPBizAction = "order_checkout"     // 订单提交 / 结算创建
	BizActOrderQuery        HTTPBizAction = "order_query"        // 订单列表 / 状态详情查询
	BizActCouponPromo       HTTPBizAction = "coupon_promo"       // 优惠券领取 / 核销 / 秒杀营销
	BizActShippingLogistics HTTPBizAction = "shipping_logistics" // 收货地址管理 / 物流轨迹履约

	// Account & Customer Profile actions
	BizActProfileRead   HTTPBizAction = "profile_read"   // 客户资料 / 实名档案读取
	BizActProfileUpdate HTTPBizAction = "profile_update" // 客户资料 / 偏好修改
	BizActKYCVerify     HTTPBizAction = "kyc_verify"     // 实名认证 / 证件资质核验

	// AI / LLM / Agent Service actions
	BizActChatCompletion HTTPBizAction = "chat_completion" // 对话补全 / 生成式推理
	BizActEmbeddingRAG   HTTPBizAction = "embedding_rag"   // 向量生成 / 知识库检索
	BizActAgentToolCall  HTTPBizAction = "agent_tool_call" // Agent 工具调用 / MCP 会话

	// Data Report & File Transfer actions
	BizActFileUpload   HTTPBizAction = "file_upload"   // 文件 / 媒体附件上传
	BizActFileDownload HTTPBizAction = "file_download" // 文件 / 制品下载
	BizActBulkExport   HTTPBizAction = "bulk_export"   // 批量报表导出 / 数据备份下载

	// Content & Search actions
	BizActSearchQuery    HTTPBizAction = "search_query"    // 搜索检索 / 筛选过滤
	BizActContentPublish HTTPBizAction = "content_publish" // 发帖评论 / 富文本内容发布
	BizActStaticAsset    HTTPBizAction = "static_asset"    // 静态前端资源加载

	// Admin & DevOps actions
	BizActAdminControl  HTTPBizAction = "admin_control"  // 后台管理操作
	BizActConfigUpdate  HTTPBizAction = "config_update"  // 系统配置 / 特性开关变更
	BizActHealthMetrics HTTPBizAction = "health_metrics" // 健康探针 / 监控遥测指标

	// Open Gateway & Webhook Integration actions
	BizActWebhookNotify HTTPBizAction = "webhook_notify" // Webhook 事件回调推送
	BizActRPCGateway    HTTPBizAction = "rpc_gateway"    // 统一 API 网关 / RPC 路由分发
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
// target business system and functional operation. Confidence is normalized
// across the actually observed modalities so access logs without bodies and
// unified-gateway RPC calls without descriptive paths are both scored fairly.
type HTTPBusinessContext struct {
	Domain      HTTPBizDomain     `json:"domain,omitempty"`
	Action      HTTPBizAction     `json:"action,omitempty"`
	CNName      string            `json:"cn_name,omitempty"`
	Confidence  float32           `json:"confidence,omitempty"`
	Criticality uint8             `json:"criticality,omitempty"` // 0=unknown, 1=low, 2=normal, 3=high, 4=tier-0(funds/auth/admin)
	Modalities  HTTPBizModalities `json:"modalities,omitempty"`
	Evidence    HTTPBizModalities `json:"evidence,omitempty"`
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

// Compiled bit indices for path / key / action-value business cues (0..63).
const (
	bizCuePay = iota
	bizCueRefund
	bizCueWithdraw
	bizCueCallback
	bizCueCardBind
	bizCueBill
	bizCueAmount
	bizCueTradeNo
	bizCueSign

	bizCueLogin
	bizCueRegister
	bizCuePwdReset
	bizCueMFAOTP
	bizCueToken
	bizCuePrivilege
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
	// Payment
	add(bizCuePay, "/pay/", "/pay?", "/payment", "/cashier", "/charge", "/prepay", "/unifyorder", "/unifiedorder", "/acquire", "/deduct", "/alipay", "/wxpay", "/wechatpay", "/stripe")
	add(bizCueRefund, "/refund", "/chargeback", "/reversal", "/cancel_pay", "/cancel-pay", "/return_money", "/reverse")
	add(bizCueWithdraw, "/withdraw", "/payout", "/transfer", "/remit", "/disburse", "/cashout", "/cash-out", "/settlement")
	add(bizCueCallback, "/pay/notify", "/pay_notify", "/payment/notify", "/pay/callback", "/payment/callback", "/alipay/notify", "/wxpay/notify", "/stripe/webhook", "/notify_url")
	add(bizCueCardBind, "/bindcard", "/bind-card", "/bind_card", "/bankcard", "/bank-card", "/bank_card", "/card/verify", "/card/bind", "/payment_methods")
	add(bizCueBill, "/bill", "/ledger", "/statement", "/reconcil", "/transactions", "/balance", "/wallet")

	// IAM
	add(bizCueLogin, "/login", "/signin", "/sign-in", "/sign_in", "/sso", "/cas/", "/authenticate", "/auth/session")
	add(bizCueRegister, "/register", "/signup", "/sign-up", "/sign_up", "/enroll", "/onboarding")
	add(bizCuePwdReset, "/password/reset", "/reset-password", "/reset_password", "/forgot-password", "/forgot_password", "/change-password", "/change_password", "/passwd")
	add(bizCueMFAOTP, "/mfa", "/2fa", "/totp", "/otp", "/sms/code", "/sms_code", "/send-code", "/send_code", "/verify-code", "/verify_code", "/captcha")
	add(bizCueToken, "/oauth/token", "/oauth2/token", "/token/refresh", "/refresh-token", "/refresh_token", "/apikey", "/api-key")
	add(bizCuePrivilege, "/role", "/permission", "/grant", "/acl", "/iam/policy", "/privilege", "/rbac")

	// Commerce
	add(bizCueCart, "/cart", "/basket", "/quote", "/pricing")
	add(bizCueCheckout, "/checkout", "/place-order", "/place_order", "/submit-order", "/submit_order", "/buy")
	add(bizCueOrder, "/order", "/orders", "/purchase", "/trade")
	add(bizCueCoupon, "/coupon", "/voucher", "/promo", "/promotion", "/redeem", "/seckill", "/flash-sale", "/campaign")
	add(bizCueLogistics, "/shipping", "/logistics", "/delivery", "/address", "/shipment", "/fulfill")

	// Account & KYC
	add(bizCueProfile, "/profile", "/account", "/user/info", "/userinfo", "/member", "/me", "/customer")
	add(bizCueKYC, "/kyc", "/realname", "/real-name", "/real_name", "/identity/verify", "/idcard", "/ocr/id")

	// AI Service
	add(bizCueAIChat, "/chat/completions", "/v1/messages", "/completions", "/generate", "/converse", "/llm/", "/aigc/")
	add(bizCueAIEmbed, "/embeddings", "/rerank", "/vector/", "/rag/", "/knowledge/search", "/retrieve")
	add(bizCueAITool, "/mcp", "/agents/", "/tool_call", "/assistant", "/workflow/run")

	// Data & File
	add(bizCueUpload, "/upload", "/multipart", "/import", "/attachment")
	add(bizCueDownload, "/download", "/files/", "/blob/", "/object/", "/artifact")
	add(bizCueExport, "/export", "/backup", "/dump", "/report/download", "/batch-export", "/batch_export")

	// Content
	add(bizCueSearch, "/search", "/query", "/suggest", "/autocomplete", "/discover", "/list")
	add(bizCuePublish, "/comment", "/post", "/publish", "/article", "/reply", "/feedback", "/review")

	// Admin & Ops
	add(bizCueAdmin, "/admin", "/console", "/manage", "/backoffice", "/internal", "/ops/")
	add(bizCueConfig, "/config", "/settings", "/feature-flag", "/system/", "/preference")
	add(bizCueHealth, "/health", "/healthz", "/readyz", "/livez", "/metrics", "/ping", "/status")

	// Integration
	add(bizCueWebhook, "/webhook", "/callback", "/hook", "/notify")
	add(bizCueRPCGateway, "/graphql", "/jsonrpc", "/rpc", "/gateway", "/router/rest", "/cgi-bin")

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
	add(bizCuePay, "pay", "precreate", "unifiedorder", "payment_intent", "trade.pay", "trade.create", "trade.page.pay", "charge")
	add(bizCueWithdraw, "withdraw", "payout", "transfer", "trans.uni.transfer", "remit", "cashout")
	add(bizCueCallback, "payment.succeeded", "trade_status_sync", "pay_notify", "charge.succeeded")
	add(bizCueCardBind, "bind_card", "bindcard", "card_verify", "setup_intent")
	add(bizCueBill, "bill.download", "query_balance", "account.log", "statement")
	add(bizCueLogin, "login", "signin", "authenticate", "sso")
	add(bizCueRegister, "register", "signup", "create_account")
	add(bizCuePwdReset, "reset_password", "change_password", "forgot_password")
	add(bizCueMFAOTP, "send_sms", "send_otp", "verify_otp", "verify_code", "mfa")
	add(bizCueToken, "refresh_token", "authorization_code", "client_credentials", "exchange_token")
	add(bizCueCheckout, "create_order", "submit_order", "checkout", "place_order")
	add(bizCueOrder, "query_order", "get_order", "order_detail", "list_orders")
	add(bizCueCoupon, "claim_coupon", "redeem_coupon", "apply_promo", "seckill")
	add(bizCueKYC, "kyc_verify", "realname_auth", "id_verify")
	add(bizCueExport, "export", "bulk_download", "dump_report")
	add(bizCueAIChat, "chat.completion", "generate_content")
	add(bizCueAITool, "tools/call", "prompts/get", "resources/read")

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
	add(bizCueAmount, "amount", "total_fee", "total_amount", "pay_amount", "cent_amount", "price", "currency", "money")
	add(bizCueRefund, "refund_amount", "refund_fee", "refund_reason", "refund_id", "out_refund_no", "refund_no")
	add(bizCueWithdraw, "withdraw_amount", "payee", "beneficiary", "iban", "swift_code", "routing_number", "payout_id", "transfer_amount")
	add(bizCueTradeNo, "out_trade_no", "trade_no", "transaction_id", "txn_id", "payment_intent", "merchant_id", "mch_id", "appid")
	add(bizCueCallback, "trade_status", "notify_id", "notify_type", "notify_time", "buyer_pay_amount", "receipt_amount")
	add(bizCueCardBind, "card_no", "card_number", "bank_card", "cvv", "cvc", "expiry", "cardholder", "pan")
	add(bizCueBill, "bill_date", "bill_type", "ledger_id", "statement_id", "available_balance")
	add(bizCueSign, "sign", "signature", "sign_type", "nonce_str", "timestamp")

	add(bizCueCredential, "password", "passwd", "pwd", "passcode", "pin_code")
	add(bizCueLogin, "username", "login_id", "remember_me")
	add(bizCueRegister, "invite_code", "confirm_password", "referral_code", "agree_terms")
	add(bizCuePwdReset, "old_password", "new_password", "reset_token")
	add(bizCueMFAOTP, "otp", "sms_code", "verify_code", "verification_code", "totp_code", "mfa_code", "captcha")
	add(bizCueToken, "grant_type", "refresh_token", "client_secret", "code_verifier", "access_token", "id_token")
	add(bizCuePrivilege, "role_id", "permissions", "privilege", "is_admin", "policy_arn", "group_ids")

	add(bizCueSKUQty, "sku_id", "product_id", "item_id", "goods_id", "quantity", "qty", "line_items")
	add(bizCueCart, "cart_id", "basket_id")
	add(bizCueOrder, "order_id", "order_no", "order_sn", "order_status")
	add(bizCueCheckout, "shipping_fee", "payment_method", "invoice_title", "delivery_time")
	add(bizCueCoupon, "coupon_id", "coupon_code", "promo_code", "voucher_id", "discount_code", "activity_id")
	add(bizCueLogistics, "shipping_address", "receiver_phone", "consignee", "tracking_no", "waybill", "zipcode", "postal_code")

	add(bizCueProfile, "nickname", "avatar_url", "bio", "birthday", "gender")
	add(bizCueKYC, "id_card", "idcard", "cert_no", "passport_no", "business_license", "face_token", "real_name")
	add(bizCuePIIField, "ssn", "social_security", "mobile", "phone_number", "id_number")

	add(bizCueAIPromptKey, "messages", "system_prompt", "max_tokens", "temperature", "top_p", "response_format")
	add(bizCueAIChat, "prompt", "completion", "stop_sequences", "stream_options")
	add(bizCueAIEmbed, "embedding", "top_k", "collection_name", "knowledge_base_id", "vector")
	add(bizCueAITool, "tools", "tool_choice", "tool_calls", "function_call", "jsonrpc", "mcp_session")

	add(bizCueExport, "export_format", "export_fields", "date_range", "file_type", "csv_delimiter")
	add(bizCueSearch, "keyword", "keywords", "search_text", "page_size", "sort_by", "filter_by", "offset")
	add(bizCuePublish, "title", "article_body", "comment_text", "parent_comment_id", "markdown")
	add(bizCueConfig, "config_key", "config_value", "feature_flags", "webhook_url", "rate_limit")

	// Response body keys
	add(bizCueRespPayOK, "prepay_id", "pay_url", "code_url", "qr_code", "client_secret", "pay_sign")
	add(bizCueRespRefundOK, "refund_status", "refund_recv_accout", "refund_channel")
	add(bizCueRespAuthToken, "expires_in", "token_type", "session_token")
	add(bizCueRespAIStream, "choices", "finish_reason", "prompt_tokens", "completion_tokens", "total_tokens")
	add(bizCueRespOrderOK, "order_sn", "order_amount", "fulfillment_status")

	m, err := ragel.CompileLiteralMask(specs)
	if err != nil {
		panic(err)
	}
	return m
}()

// httpBizAccum collects business evidence in O(1) per field with zero heap
// allocations across both FlowFastSink and standard FieldSession paths.
type httpBizAccum struct {
	pathBits           uint64
	queryKeyBits       uint64
	bodyKeyBits        uint64
	actionValBits      uint64
	respBits           uint64
	respStatus         uint16
	modalities         HTTPBizModalities
	pendingDispatchPar int32
	pendingDispatchLoc uint8 // 1=query, 2=form, 3=json
	numericAmountHit   bool
}

func isBizDispatchKey(name string) bool {
	n := len(name)
	if n < 2 || n > 20 {
		return false
	}
	switch name[0] | 32 {
	case 'a':
		return eqFoldTrimJSONKey(name, "action") || eqFoldTrimJSONKey(name, "api")
	case 'b':
		return eqFoldTrimJSONKey(name, "biz_type") || eqFoldTrimJSONKey(name, "biz_code") || eqFoldTrimJSONKey(name, "biz")
	case 'c':
		return eqFoldTrimJSONKey(name, "cmd") || eqFoldTrimJSONKey(name, "command")
	case 'e':
		return eqFoldTrimJSONKey(name, "event") || eqFoldTrimJSONKey(name, "event_type")
	case 'm':
		return eqFoldTrimJSONKey(name, "method")
	case 'o':
		return eqFoldTrimJSONKey(name, "op") || eqFoldTrimJSONKey(name, "operation") || eqFoldTrimJSONKey(name, "operationname")
	case 's':
		return eqFoldTrimJSONKey(name, "service") || eqFoldTrimJSONKey(name, "scene")
	case 't':
		return eqFoldTrimJSONKey(name, "trade_type") || eqFoldTrimJSONKey(name, "txn_type") || eqFoldTrimJSONKey(name, "type")
	}
	return false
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
	lo, _ := bizPathLiteralMask.Matches(pathBytes)
	b.pathBits |= lo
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
	}
	if aliasBit >= 0 && aliasBit < 64 {
		bit := uint64(1) << uint(aliasBit)
		if loc == LocQuery {
			b.queryKeyBits |= bit
		} else {
			b.bodyKeyBits |= bit
		}
	}
	if n >= 3 && n <= 64 {
		raw := unsafe.Slice(unsafe.StringData(name), n)
		lo, _ := bizKeyLiteralMask.Matches(raw)
		if lo != 0 {
			if loc == LocQuery {
				b.queryKeyBits |= lo
			} else {
				b.bodyKeyBits |= lo
			}
		}
	}
	if isBizDispatchKey(name) {
		b.pendingDispatchPar = parent
		if loc == LocQuery {
			b.pendingDispatchLoc = 1
		} else {
			b.pendingDispatchLoc = 2
		}
	} else if b.pendingDispatchPar == parent {
		b.pendingDispatchLoc = 0
	}
}

func (b *httpBizAccum) observeValue(loc ParamLocation, parent int32, keyName string, raw []byte) {
	if loc == LocQuery {
		b.modalities |= BizModQuery
	} else if loc == LocBody {
		b.modalities |= BizModReqBody
	}
	if len(raw) == 0 {
		return
	}
	if b.pendingDispatchLoc != 0 && (parent == b.pendingDispatchPar || isBizDispatchKey(keyName)) && len(raw) <= 128 {
		lo, _ := bizActionValueLiteralMask.Matches(raw)
		b.actionValBits |= lo
	}
	if !b.numericAmountHit && (b.queryKeyBits|b.bodyKeyBits)&(1<<bizCueAmount|1<<bizCueRefund|1<<bizCueWithdraw) != 0 &&
		len(keyName) >= 3 && len(keyName) <= 24 && isNumericOrMoneyText(raw) {
		kraw := unsafe.Slice(unsafe.StringData(keyName), len(keyName))
		lo, _ := bizKeyLiteralMask.Matches(kraw)
		if lo&(1<<bizCueAmount|1<<bizCueRefund|1<<bizCueWithdraw) != 0 {
			b.numericAmountHit = true
		}
	}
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
		lo, _ := bizKeyLiteralMask.Matches(raw)
		b.respBits |= lo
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
	// 1. Payment & Settlement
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
		respMask:   0,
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
	},
	{
		domain: BizDomainIAM, action: BizActLoginSSO, cnName: "身份认证·用户登录/SSO", criticality: 4, writePref: 1,
		pathMask:   1 << bizCueLogin,
		strongKey:  (1 << bizCueLogin) | (1 << bizCueCredential),
		supportKey: 1 << bizCueToken,
		actValMask: 1 << bizCueLogin,
		respMask:   (1 << bizCueRespAuthToken) | (1 << bizCueLogin),
	},

	// 3. Commerce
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
	},
	{
		domain: BizDomainCommerce, action: BizActShippingLogistics, cnName: "电商交易·收货地址/物流", criticality: 2, writePref: 0,
		pathMask:   1 << bizCueLogistics,
		strongKey:  1 << bizCueLogistics,
		supportKey: (1 << bizCueOrder) | (1 << bizCuePIIField),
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
	},
	{
		domain: BizDomainAccount, action: BizActProfileRead, cnName: "客户档案·个人信息查询", criticality: 3, writePref: -1,
		pathMask:  1 << bizCueProfile,
		strongKey: (1 << bizCueProfile) | (1 << bizCuePIIField),
		respMask:  (1 << bizCueKYC) | (1 << bizCuePIIField),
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
		domain: BizDomainDataFile, action: BizActBulkExport, cnName: "数据文件·批量导出/备份下载", criticality: 4, writePref: 0,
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

	// 7. Admin & Ops
	{
		domain: BizDomainAdminOps, action: BizActConfigUpdate, cnName: "运维后台·系统配置变更", criticality: 4, writePref: 1,
		pathMask:   1 << bizCueConfig,
		strongKey:  1 << bizCueConfig,
		supportKey: 1 << bizCueAdmin,
	},
	{
		domain: BizDomainAdminOps, action: BizActHealthMetrics, cnName: "运维后台·健康监控探针", criticality: 1, writePref: -1,
		pathMask: 1 << bizCueHealth,
	},
	{
		domain: BizDomainAdminOps, action: BizActAdminControl, cnName: "运维后台·管理控制操作", criticality: 4, writePref: 0,
		pathMask: 1 << bizCueAdmin,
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

	// 9. Integration
	{
		domain: BizDomainIntegration, action: BizActWebhookNotify, cnName: "开放集成·Webhook事件回调", criticality: 3, writePref: 1,
		pathMask:   1 << bizCueWebhook,
		supportKey: 1 << bizCueSign,
	},
	{
		domain: BizDomainIntegration, action: BizActRPCGateway, cnName: "开放集成·统一API网关/RPC", criticality: 3, writePref: 1,
		pathMask: 1 << bizCueRPCGateway,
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

	pathBits := b.pathBits
	if reqEv.path.staticExt {
		pathBits |= 1 << bizCueStatic
	}
	if reqEv.path.bulkExport || respEv.export {
		pathBits |= 1 << bizCueExport
	}
	if reqEv.path.upload || reqEv.bodyUpload || p.isMultipart {
		pathBits |= 1 << bizCueUpload
	}

	// Fast static-asset short-circuit when GET/HEAD hits an explicit static asset path without RPC/API body.
	isWrite := reqEv.method == plans.MethodPost || reqEv.method == plans.MethodPut ||
		reqEv.method == plans.MethodPatch || reqEv.method == plans.MethodDelete ||
		p.method == "POST" || p.method == "PUT" || p.method == "PATCH" || p.method == "DELETE"
	isRead := !isWrite && (reqEv.method == plans.MethodRead || p.method == "GET" || p.method == "HEAD")

	if isRead && reqEv.path.staticExt && (b.queryKeyBits|b.bodyKeyBits|b.actionValBits) == 0 &&
		pathBits&^((1<<bizCueStatic)|(1<<bizCueDownload)) == 0 {
		return HTTPBusinessContext{
			Domain:      BizDomainContent,
			Action:      BizActStaticAsset,
			CNName:      "内容服务·静态前端资源",
			Confidence:  0.94,
			Criticality: 1,
			Modalities:  mods,
			Evidence:    BizModMethod | BizModPath,
		}
	}

	allKeyBits := b.queryKeyBits | b.bodyKeyBits
	if (pathBits | allKeyBits | b.actionValBits | b.respBits) == 0 {
		return HTTPBusinessContext{Modalities: mods}
	}

	const specificPayMask = (1 << bizCueRefund) | (1 << bizCueCallback) |
		(1 << bizCueWithdraw) | (1 << bizCueCardBind) | (1 << bizCueBill)
	hasSpecificPayOp := (pathBits|allKeyBits|b.actionValBits)&specificPayMask != 0 && b.respBits&(1<<bizCueRespPayOK) == 0

	bestIdx := -1
	bestScore := int32(0)
	var bestEv HTTPBizModalities

	for i := range bizActionCatalog {
		sp := &bizActionCatalog[i]
		var score int32
		var ev HTTPBizModalities

		effPathBits := pathBits
		if sp.action == BizActPayCreate && hasSpecificPayOp {
			effPathBits &^= 1 << bizCuePay
		}
		if effPathBits&sp.pathMask != 0 {
			// Generic gateway/webhook paths carry lower base weight so inner body action wins when present.
			if sp.domain == BizDomainIntegration || sp.action == BizActAdminControl {
				score += 36
			} else {
				score += 62
			}
			ev |= BizModPath
		}
		if b.actionValBits&sp.actValMask != 0 {
			score += 72
			if b.pendingDispatchLoc == 1 {
				ev |= BizModQuery
			} else {
				ev |= BizModReqBody
			}
		}
		if allKeyBits&sp.strongKey != 0 {
			cnt := int32(bits.OnesCount64(allKeyBits & sp.strongKey))
			score += 44 + min(cnt-1, 2)*14
			if b.queryKeyBits&sp.strongKey != 0 {
				ev |= BizModQuery
			}
			if b.bodyKeyBits&sp.strongKey != 0 {
				ev |= BizModReqBody
			}
		}
		if allKeyBits&sp.supportKey != 0 && (score > 0 || bits.OnesCount64(allKeyBits&sp.supportKey) >= 2) {
			cnt := int32(bits.OnesCount64(allKeyBits & sp.supportKey))
			score += min(cnt, 3) * 14
			if b.queryKeyBits&sp.supportKey != 0 {
				ev |= BizModQuery
			}
			if b.bodyKeyBits&sp.supportKey != 0 {
				ev |= BizModReqBody
			}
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
			if isWrite {
				score += 12
				ev |= BizModMethod
			} else if isRead && sp.action != BizActRefund && sp.action != BizActLoginSSO && sp.action != BizActMFAOTP {
				score -= 14
			}
		} else if sp.writePref < 0 {
			if isRead {
				score += 12
				ev |= BizModMethod
			} else if isWrite && sp.action == BizActOrderQuery {
				// POST /order with write verb & no query action prefers OrderCheckout over OrderQuery.
				if pathBits&(1<<bizCueOrder) != 0 && b.actionValBits&(1<<bizCueOrder) == 0 {
					score -= 18
				}
			}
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

	// Special promotion: POST /orders with SKU/Amount/Order keys without explicit /checkout segment -> OrderCheckout
	if bestIdx >= 0 && bizActionCatalog[bestIdx].action == BizActOrderQuery && isWrite && b.actionValBits&(1<<bizCueOrder) == 0 {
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
		return HTTPBusinessContext{Modalities: mods}
	}

	// Modality-aware confidence normalization: an access log (no ReqBody/RespBody)
	// with a clear path + method + status achieves high confidence without body penalty,
	// whereas a generic gateway path (/gateway) without body stays appropriately low-confidence.
	denom := float32(95.0)
	if mods&(BizModReqBody|BizModRespBody) != 0 {
		denom = 115.0
	}
	conf := float32(bestScore) / denom
	if conf > 0.99 {
		conf = 0.99
	}
	if conf < 0.30 {
		return HTTPBusinessContext{Modalities: mods}
	}
	win := &bizActionCatalog[bestIdx]
	return HTTPBusinessContext{
		Domain:      win.domain,
		Action:      win.action,
		CNName:      win.cnName,
		Confidence:  conf,
		Criticality: win.criticality,
		Modalities:  mods,
		Evidence:    bestEv,
	}
}

// ClassifyHTTPExchangeBusiness extracts the unified HTTPBusinessContext from
// a raw HTTP request and optional raw HTTP response in a single pass.
func ClassifyHTTPExchangeBusiness(rawReq, rawResp []byte) HTTPBusinessContext {
	return DissectHTTP(rawReq, rawResp, FlowMeta{}).Business
}
