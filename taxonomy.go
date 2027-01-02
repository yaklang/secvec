package secvec

// SpaceKind identifies the target protocol tier / semantic domain of a Model
// within the unified nested PVec(64) ⊂ PVec2x(128) ⊂ PVec4x(256) hierarchy.
type SpaceKind uint8

const (
	SpacePayload SpaceKind = 1 // L7 payload & parameter vector space (64d or 128d)
	SpaceFlow    SpaceKind = 2 // HTTP application & Req/Resp interaction space (128d PVec2x)
	SpaceWire    SpaceKind = 3 // Full stack L4/TLS/Session/Raw-proto space (256d PVec4x)
)

func (s SpaceKind) String() string {
	switch s {
	case SpacePayload:
		return "payload"
	case SpaceFlow:
		return "http_flow"
	case SpaceWire:
		return "transport_wire"
	default:
		return "unified"
	}
}

// ClassMeta describes a classification label and its standard security taxonomy
// mappings (CWE and MITRE ATT&CK), including Chinese human-readable labels.
type ClassMeta struct {
	Name          string `json:"name"`
	CNName        string `json:"cn_name,omitempty"` // 中文分类/攻击短名，如 "SQL 注入"
	Category      string `json:"category"`          // "attack", "benign", "request", "response", "traffic", "wire"
	IsAttack      bool   `json:"is_attack"`         // true if security threat / anomaly
	Severity      uint8  `json:"severity"`          // 0=info/benign, 1=low, 2=medium, 3=high, 4=critical
	CWE           string `json:"cwe,omitempty"`     // e.g. "CWE-89"
	AttackID      string `json:"attack_id,omitempty"`
	AttackTactic  string `json:"attack_tactic,omitempty"`
	Description   string `json:"description,omitempty"`
	CNDescription string `json:"cn_description,omitempty"` // 攻击方式或流量形态的中文详细描述
}

// Predefined PayloadClass names (17 Attack/Recon Vectors + 12 Orthogonal Benign Anchors + Open-Set UnknownUnclassified).
// Note: ClassBenignContact is consolidated into ClassBenignURIPath pre-GA to eliminate
// email/URI overlap and make room for dedicated JS/Code, Rich-Article/HTML, and Crawler/Bot anchors.
const (
	// Structural families have no row in the fixed payload model or its training roster.
	ClassFileUpload       = "AtkFileUpload"
	ClassHPP              = "AtkHPP"
	ClassJSONParser       = "AtkJSONParser"
	ClassProtoPollution   = "AtkProtoPollution"
	ClassHTTPSmuggling    = "AtkHTTPSmuggling"
	ClassDLPSecretPII     = "AtkDLPSecretPII"
	ClassSQLi             = "AtkSQLi"
	ClassXSS              = "AtkXSS"
	ClassCMDi             = "AtkCMDi"
	ClassPathTraversal    = "AtkPathTraversal"
	ClassSSTI             = "AtkSSTI"
	ClassSSRF             = "AtkSSRF"
	ClassDeserialization  = "AtkDeserialization"
	ClassJNDI             = "AtkJNDI"
	ClassXXE              = "AtkXXE"
	ClassCodeWebShell     = "AtkCodeWebShell"
	ClassNoSQLiLDAPi      = "AtkNoSQLiLDAPi"
	ClassCRLF             = "AtkCRLF"
	ClassOpenRedirect     = "AtkOpenRedirect"
	ClassAuthTamper       = "AtkAuthTamper"
	ClassPromptInjection  = "AtkPromptInjection"
	ClassSuspiciousObfusc = "SuspiciousObfuscation"
	ClassReconScanner     = "ReconScannerProbe" // Automated scanner UAs & sensitive admin/debug/backup endpoint recon (CWE-200 / T1595)

	ClassBenignNumeric     = "BenignNumeric"
	ClassBenignAlphaIdent  = "BenignAlphaIdent"
	ClassBenignHashUUID    = "BenignHashUUID"
	ClassBenignTokenB64    = "BenignTokenB64"
	ClassBenignStructured  = "BenignStructured"
	ClassBenignURIPath     = "BenignURIPath"
	ClassBenignCodeJS      = "BenignCodeJS"    // Minified/bundled production JS (.min.js) & multi-language source code
	ClassBenignMarkupDoc   = "BenignMarkupDoc" // Long technical Markdown articles, blog posts, & clean CMS rich-text HTML
	ClassBenignNaturalText = "BenignNaturalText"
	ClassBenignRegexRule   = "BenignRegexRule"  // Regular expression patterns (PCRE/RE2/JS/JSON-Schema) & WAF/Suricata/YARA rule signatures (No-CWE)
	ClassBenignConfigLog   = "BenignConfigLog"  // Benign YAML/TOML/INI/Nginx/systemd configs, structured app logs, & non-threat operational text blocks (No-CWE)
	ClassBenignCrawlerBot  = "BenignCrawlerBot" // Known search/AI/monitoring crawler UAs, robots.txt, sitemap.xml, ads.txt, & /.well-known discovery traffic (No-CWE)
	ClassBenignContact     = ClassBenignURIPath // Pre-GA alias: emails/timestamps merged into URI/contact clean identifier anchor

	// Open-set abstention label returned when an input is far from ALL known attack & benign quality centers
	// and has no active exploit primitives, refusing to force-misclassify unclassifiable traffic.
	ClassUnknownUnclassified = "UnknownUnclassified"
)

// Predefined HTTP RequestClass names (evaluated on 128d PVec2x).
const (
	ReqAuthLogin     = "ReqAuthLogin"
	ReqAdminControl  = "ReqAdminControl"
	ReqDataQuery     = "ReqDataQuery"
	ReqBulkExport    = "ReqBulkExport"
	ReqFileUpload    = "ReqFileUpload"
	ReqDebugMetadata = "ReqDebugMetadata"
	ReqWebhookRPC    = "ReqWebhookRPC"
	ReqStaticAsset   = "ReqStaticAsset"
)

// Predefined HTTP ResponseClass names (evaluated on 128d PVec2x).
const (
	RespNormalAPI        = "RespNormalAPI"
	RespNormalPage       = "RespNormalPage"
	RespAuthDenied       = "RespAuthDenied"
	RespBizError         = "RespBizError"
	RespStackTraceLeak   = "RespStackTraceLeak"
	RespSecretConfigLeak = "RespSecretConfigLeak"
	RespDirListing       = "RespDirListing"
	RespCmdEcho          = "RespCmdEcho"
	RespAbnormalDump     = "RespAbnormalDump"
)

// Predefined bidirectional HTTP TrafficClass names (evaluated on 128d PVec2x).
const (
	TfcNormalUser       = "TfcNormalUser"
	TfcNormalAPIClient  = "TfcNormalAPIClient"
	TfcReconScan        = "TfcReconScan"
	TfcCredentialBrute  = "TfcCredentialBrute"
	TfcExploitBlocked   = "TfcExploitBlocked"
	TfcExploitSucceeded = "TfcExploitSucceeded"
	TfcSensitiveLeak    = "TfcSensitiveLeak"
	TfcAIAgentProbe     = "TfcAIAgentProbe"
)

// Predefined L4/TLS/Session/Raw-Protocol WireClass names (evaluated on 256d PVec4x).
const (
	WireNormal          = "WireNormal"
	WireFragmentBypass  = "WireFragmentBypass"
	WireC2Beacon        = "WireC2Beacon"
	WireDNSTunnel       = "WireDNSTunnel"
	WireSlowDoS         = "WireSlowDoS"
	WireRawProtoExploit = "WireRawProtoExploit"
	WireReconSweep      = "WireReconSweep"
	WireHighFreqFuzzer  = "WireHighFreqFuzzer"
	WireAIAgentSession  = "WireAIAgentSession"
)

var builtinTaxonomy = map[string]ClassMeta{
	// --- 16 Attack Payload Classes ---
	ClassSQLi: {
		Name: ClassSQLi, CNName: "SQL 注入", Category: "attack", IsAttack: true, Severity: 4,
		CWE: "CWE-89", AttackID: "T1190", AttackTactic: "TA0001",
		Description:   "SQL Injection (Union, Boolean/Time Blind, Error-based, Stacked)",
		CNDescription: "SQL 数据库注入（UNION 联合查询、布尔/时间盲注、报错回显注入、堆叠查询与内联注释绕过）",
	},
	ClassXSS: {
		Name: ClassXSS, CNName: "跨站脚本 (XSS)", Category: "attack", IsAttack: true, Severity: 3,
		CWE: "CWE-79", AttackID: "T1059.007", AttackTactic: "TA0002",
		Description:   "Cross-Site Scripting (HTML tag, event handler, javascript URI, DOM sink)",
		CNDescription: "跨站脚本注入（HTML 危险标签、DOM 事件处理器、javascript: 伪协议与前端执行汇点）",
	},
	ClassCMDi: {
		Name: ClassCMDi, CNName: "操作系统命令注入", Category: "attack", IsAttack: true, Severity: 4,
		CWE: "CWE-78", AttackID: "T1059", AttackTactic: "TA0002",
		Description:   "OS Command Injection (Shell pipes, subshells, PowerShell, cmd.exe)",
		CNDescription: "OS 命令注入（Shell 管道拼接、$() 与反引号子命令替换、环境变量绕过、PowerShell/cmd/SSI 指令执行）",
	},
	ClassPathTraversal: {
		Name: ClassPathTraversal, CNName: "目录穿越与任意文件读取", Category: "attack", IsAttack: true, Severity: 3,
		CWE: "CWE-22", AttackID: "T1083", AttackTactic: "TA0007",
		Description:   "Path Traversal & Local File Inclusion (../, sensitive OS/config files)",
		CNDescription: "路径遍历与本地文件包含（../ 多层跨目录回溯、编码绕过及操作系统/应用敏感配置文件读取）",
	},
	ClassSSTI: {
		Name: ClassSSTI, CNName: "服务端模板与表达式注入 (SSTI)", Category: "attack", IsAttack: true, Severity: 4,
		CWE: "CWE-1336", AttackID: "T1190", AttackTactic: "TA0001",
		Description:   "Server-Side Template & Expression Injection (Jinja2, Twig, SpEL, Freemarker)",
		CNDescription: "服务端模板与表达式引擎注入（Jinja2、Twig、Freemarker、Velocity、SpEL/OGNL 沙箱逃逸与类链反射）",
	},
	ClassSSRF: {
		Name: ClassSSRF, CNName: "服务端请求伪造 (SSRF)", Category: "attack", IsAttack: true, Severity: 3,
		CWE: "CWE-918", AttackID: "T1090", AttackTactic: "TA0011",
		Description:   "Server-Side Request Forgery (Cloud metadata, internal IPs, dangerous URI schemes)",
		CNDescription: "服务端请求伪造（云元数据 169.254.169.254 探测、内网私网地址进制转换绕过及 gopher/dict/file 危险协议调用）",
	},
	ClassDeserialization: {
		Name: ClassDeserialization, CNName: "不安全反序列化", Category: "attack", IsAttack: true, Severity: 4,
		CWE: "CWE-502", AttackID: "T1190", AttackTactic: "TA0001",
		Description:   "Insecure Deserialization (Java Serialization, Fastjson/Jackson, PHP Object, Pickle)",
		CNDescription: "恶意对象反序列化利用（Java 序列化魔数与 Gadget 链、Fastjson/Jackson 多态类型注入、PHP 对象与 Python Pickle 反序列化）",
	},
	ClassJNDI: {
		Name: ClassJNDI, CNName: "JNDI / Log4Shell 远程注入", Category: "attack", IsAttack: true, Severity: 4,
		CWE: "CWE-917", AttackID: "T1190", AttackTactic: "TA0001",
		Description:   "JNDI / Log4Shell Lookup Injection (${jndi:ldap/rmi/dns:...} and nested variants)",
		CNDescription: "JNDI 目录服务动态查找注入（${jndi:ldap/rmi/dns:...} 及 ${lower:...} 多层嵌套插值混淆绕过）",
	},
	ClassXXE: {
		Name: ClassXXE, CNName: "XML 外部实体注入 (XXE)", Category: "attack", IsAttack: true, Severity: 4,
		CWE: "CWE-611", AttackID: "T1005", AttackTactic: "TA0009",
		Description:   "XML External Entity Injection (DOCTYPE ENTITY SYSTEM/PUBLIC)",
		CNDescription: "XML 外部实体声明与引用注入（DOCTYPE ENTITY SYSTEM/PUBLIC 本地文件窃取、参数实体外带与 SSRF 探测）",
	},
	ClassCodeWebShell: {
		Name: ClassCodeWebShell, CNName: "动态代码注入与 WebShell", Category: "attack", IsAttack: true, Severity: 4,
		CWE: "CWE-94", AttackID: "T1505.003", AttackTactic: "TA0003",
		Description:   "Code Injection & WebShell Payload (eval/assert/system, Behinder/Godzilla patterns)",
		CNDescription: "服务端动态代码执行与 WebShell 载荷（eval/assert/system/hex2bin 执行链、冰蝎/哥斯拉加密木马及无字母混淆脚本）",
	},
	ClassNoSQLiLDAPi: {
		Name: ClassNoSQLiLDAPi, CNName: "NoSQL / LDAP 操作符注入", Category: "attack", IsAttack: true, Severity: 3,
		CWE: "CWE-943", AttackID: "T1190", AttackTactic: "TA0001",
		Description:   "NoSQL & LDAP Operator Injection ($ne, $gt, $where, $regex, LDAP wildcards)",
		CNDescription: "非关系型数据库与目录查询操作符注入（MongoDB $ne/$gt/$where/$regex 认证绕过及 LDAP 过滤器通配符注入）",
	},
	ClassHTTPSmuggling: {
		Name: ClassHTTPSmuggling, CNName: "内层消息长度冲突", Category: "attack", IsAttack: true, Severity: 2,
		Description:   "Conflicting length or transfer declarations in a single embedded message",
		CNDescription: "单个字段内的消息存在长度或编码冲突，需确认业务是否按协议转发或解析",
	},
	ClassProtoPollution: {
		Name: ClassProtoPollution, CNName: "对象原型链属性写入", Category: "attack", IsAttack: true, Severity: 2,
		Description:   "A property assignment through a shared prototype path, requiring receiver-specific binding semantics",
		CNDescription: "完整的原型链属性赋值，需结合接收端的路径绑定与对象合并方式判断",
	},
	ClassJSONParser: {
		Name: ClassJSONParser, CNName: "JSON 成员写入冲突", Category: "attack", IsAttack: true, Severity: 2,
		Description:   "Conflicting scalar values under identical or visually confusable JSON names",
		CNDescription: "同一对象内的同名或近形成员具有相互冲突的值，需确认解析器和业务的处理方式",
	},
	ClassFileUpload: {
		Name: ClassFileUpload, CNName: "上传内容中的执行映射", Category: "attack", IsAttack: true, Severity: 2,
		Description:   "A complete server configuration associates an extension with an executable handler",
		CNDescription: "配置将文件后缀绑定到执行处理程序，需另行确认上传目的与解释环境",
	},
	ClassHPP: {
		Name: ClassHPP, CNName: "参数写入冲突", Category: "attack", IsAttack: true, Severity: 2,
		Description:   "Conflicting writes under indexed parameter binding",
		CNDescription: "追加元素后以不同值改写同一下标，需结合参数绑定语义判断",
	},
	ClassDLPSecretPII: {
		Name: ClassDLPSecretPII, CNName: "敏感凭据与个人隐私泄露 (DLP / PII)", Category: "attack", IsAttack: true, Severity: 3,
		CWE: "CWE-359", AttackID: "T1552", AttackTactic: "TA0006",
		Description:   "Sensitive Secret, Credential, Private Key, or Checksum-Verified PII Disclosure",
		CNDescription: "请求或响应中携带未脱敏私钥、云/AI 平台活跃密钥、明文数据库凭据或经校验通过的身份证/银行卡/SSN 等个人敏感隐私信息",
	},
	ClassCRLF: {
		Name: ClassCRLF, CNName: "CRLF 响应拆分与头部注入", Category: "attack", IsAttack: true, Severity: 2,
		CWE: "CWE-113", AttackID: "T1190", AttackTactic: "TA0001",
		Description:   "CRLF / HTTP Response Splitting (%0d%0a header injection)",
		CNDescription: "HTTP 回车换行注入与响应拆分（%0d%0a / 孤立换行符伪造 Set-Cookie、Location 或篡改响应头）",
	},
	ClassOpenRedirect: {
		Name: ClassOpenRedirect, CNName: "任意 URL 开放重定向", Category: "attack", IsAttack: true, Severity: 2,
		CWE: "CWE-601", AttackID: "T1566.002", AttackTactic: "TA0001",
		Description:   "URL Redirection to Untrusted Site (//evil, protocol-relative & callback hijack)",
		CNDescription: "不可信外部地址重定向（//evil 协议相对路径、反斜杠域名混淆及登录回调/OAuth 跳转劫持）",
	},
	ClassAuthTamper: {
		Name: ClassAuthTamper, CNName: "认证凭据与 JWT 篡改", Category: "attack", IsAttack: true, Severity: 3,
		CWE: "CWE-287", AttackID: "T1550.001", AttackTactic: "TA0008",
		Description:   "Authentication Token Tampering (JWT alg:none, forged claims, malformed bearer)",
		CNDescription: "身份认证令牌伪造与降级篡改（JWT alg:none 签名剥离、特权声明伪造及畸形 Bearer 凭据绕过）",
	},
	ClassPromptInjection: {
		Name: ClassPromptInjection, CNName: "大模型提示词注入 (Prompt Injection)", Category: "attack", IsAttack: true, Severity: 3,
		CWE: "CWE-1427", AttackID: "T1059", AttackTactic: "TA0002",
		Description:   "LLM Prompt Injection & Agent Tool Hijack (Instruction override, role delimiter spoofing)",
		CNDescription: "LLM 提示词越狱与智能体工具劫持（覆盖系统指令、伪造角色分隔符、诱导泄露系统提示词或越权调用外部工具）",
	},
	ClassSuspiciousObfusc: {
		Name: ClassSuspiciousObfusc, CNName: "高熵多层编码与混淆载荷", Category: "attack", IsAttack: true, Severity: 2,
		CWE: "CWE-693", AttackID: "T1027", AttackTactic: "TA0005",
		Description:   "Heavy Multi-Layer Encoding / High-Entropy Obfuscated Payload",
		CNDescription: "重度多层嵌套编码与高熵变形混淆（JSFuck/AAEncode/Packer、原型链污染 __proto__ 或格式化字符串异常载荷）",
	},
	ClassReconScanner: {
		Name: ClassReconScanner, CNName: "自动化扫描器与敏感资产探测", Category: "recon", IsAttack: true, Severity: 2,
		CWE: "CWE-200", AttackID: "T1595", AttackTactic: "TA0043",
		Description:   "Automated Security Scanner & Sensitive Admin/Debug/Backup Asset Reconnaissance Probe",
		CNDescription: "自动化安全扫描器指纹（sqlmap/nuclei/nikto/ffuf/xray 等）或针对后台管理、调试接口、备份归档与元数据端点的主动测绘探测",
	},

	// --- 12 Orthogonal Benign Anchor Classes (No-CWE / Non-Threat) ---
	ClassBenignNumeric: {
		Name: ClassBenignNumeric, CNName: "正常数值标量", Category: "benign",
		Description:   "Clean numeric scalar (integer, float, boolean, timestamp)",
		CNDescription: "纯数字标量（整数、浮点数、布尔值或标准时间戳）",
	},
	ClassBenignAlphaIdent: {
		Name: ClassBenignAlphaIdent, CNName: "正常字母标识符", Category: "benign",
		Description:   "Clean alphabetic word, enum, or identifier",
		CNDescription: "纯字母枚举值、单词或常规业务字段标识符",
	},
	ClassBenignHashUUID: {
		Name: ClassBenignHashUUID, CNName: "标准哈希或 UUID", Category: "benign",
		Description:   "Hex hash (MD5/SHA) or standard UUID",
		CNDescription: "十六进制摘要（MD5/SHA）、W3C TraceID 或标准 UUID",
	},
	ClassBenignTokenB64: {
		Name: ClassBenignTokenB64, CNName: "标准 Base64 或签名令牌", Category: "benign",
		Description:   "Standard Base64 value or well-formed signed JWT",
		CNDescription: "合规 Base64 编码数据或结构完整的已签名 JWT 令牌",
	},
	ClassBenignStructured: {
		Name: ClassBenignStructured, CNName: "正常结构化数据", Category: "benign",
		Description:   "Benign JSON, XML, GraphQL, or key-value parameter",
		CNDescription: "配平的业务 JSON、XML、GraphQL 查询或常规键值对参数",
	},
	ClassBenignURIPath: {
		Name: ClassBenignURIPath, CNName: "正常 URL 路径或联系信息", Category: "benign",
		Description:   "Normal public URL, REST route path, or RFC email/contact",
		CNDescription: "合规公共 URL、REST 路由路径或标准邮箱/联系标识",
	},
	ClassBenignCodeJS: {
		Name: ClassBenignCodeJS, CNName: "正常前端压缩包或工程源码", Category: "benign",
		Description:   "Minified/bundled production JS (.min.js, Webpack/Vite) or multi-language source code",
		CNDescription: "生产环境前端打包产物（.min.js / Webpack / Vite）或多语言工程源代码",
	},
	ClassBenignMarkupDoc: {
		Name: ClassBenignMarkupDoc, CNName: "正常技术文档或富文本 HTML", Category: "benign",
		Description:   "Long technical Markdown article, tutorial blog post, or clean CMS rich-text HTML",
		CNDescription: "含代码围栏的 Markdown 技术文章、教程博客或干净 CMS 富文本 HTML",
	},
	ClassBenignNaturalText: {
		Name: ClassBenignNaturalText, CNName: "正常自然语言文本", Category: "benign",
		Description:   "Natural human prose, customer message, or search query",
		CNDescription: "人类自然语言对话、工单留言或常规搜索词",
	},
	ClassBenignRegexRule: {
		Name: ClassBenignRegexRule, CNName: "正常正则文本与规则签名", Category: "benign",
		Description:   "Regular expression pattern (PCRE/RE2/JS/JSON-Schema) or defensive WAF/Suricata/YARA rule signature text (no threat)",
		CNDescription: "正则表达式模式（PCRE/RE2/JS/JSON-Schema）或 WAF/Suricata/FireTpl 防御规则特征文本（无威胁、无 CWE）",
	},
	ClassBenignConfigLog: {
		Name: ClassBenignConfigLog, CNName: "正常配置日志与无威胁文本块", Category: "benign",
		Description:   "Benign YAML/TOML/INI/Nginx/systemd configuration block, structured application log, or operational non-threat text block (no threat)",
		CNDescription: "正常 YAML/TOML/INI/Nginx/systemd 配置文件块、结构化应用/审计日志或常规运维非威胁文本块（无威胁、无 CWE）",
	},
	ClassBenignCrawlerBot: {
		Name: ClassBenignCrawlerBot, CNName: "常见合规爬虫与站点发现流量", Category: "benign",
		Description:   "Known search/AI/monitoring crawler User-Agent (Googlebot/Bingbot/Baiduspider/GPTBot/ClaudeBot/kube-probe), robots.txt, sitemap.xml, ads.txt, or /.well-known discovery traffic (no threat)",
		CNDescription: "主流搜索引擎、AI 爬虫与运维探活（Googlebot/Bingbot/Baiduspider/GPTBot/ClaudeBot/kube-probe 等）及 robots.txt、sitemap.xml、ads.txt、/.well-known 标准站点发现流量（无威胁、无 CWE）",
	},
	ClassUnknownUnclassified: {
		Name: ClassUnknownUnclassified, CNName: "未知未归类流量（拒识保留）", Category: "unknown",
		Description:   "Open-set abstention: sample lies outside known attack and benign quality centers with zero active exploit primitives and is intentionally not force-classified",
		CNDescription: "开集未知分布样本：偏离所有已知攻击与正常质量中心且无明确漏洞利用原语，系统主动拒识不强行归类（无 CWE）",
	},

	// --- Request Classes ---
	ReqAuthLogin: {
		Name: ReqAuthLogin, CNName: "认证登录请求", Category: "request",
		Description:   "Authentication, login, OAuth token exchange, session endpoint",
		CNDescription: "身份登录、OAuth 令牌交换或会话认证接口请求",
	},
	ReqAdminControl: {
		Name: ReqAdminControl, CNName: "后台管理控制请求", Category: "request", Severity: 2,
		Description:   "Administrative management, config update, user/role mutation",
		CNDescription: "管理后台配置变更、权限或用户角色修改请求",
	},
	ReqDataQuery: {
		Name: ReqDataQuery, CNName: "常规数据查询请求", Category: "request",
		Description:   "Standard API data query, pagination, filtering",
		CNDescription: "标准业务 API 数据查询、分页与筛选请求",
	},
	ReqBulkExport: {
		Name: ReqBulkExport, CNName: "批量导出与下载请求", Category: "request", Severity: 2,
		Description:   "Bulk report export, backup download, dataset dump request",
		CNDescription: "大批量报表导出、备份下载或数据集拉取请求",
	},
	ReqFileUpload: {
		Name: ReqFileUpload, CNName: "文件上传请求", Category: "request", Severity: 2,
		Description:   "Multipart or binary file upload request",
		CNDescription: "Multipart 表单或二进制文件流上传请求",
	},
	ReqDebugMetadata: {
		Name: ReqDebugMetadata, CNName: "敏感调试与元数据探测", Category: "request", IsAttack: true, Severity: 2,
		CWE: "CWE-200", AttackID: "T1595.002", AttackTactic: "TA0043",
		Description:   "Debug/Actuator/OpenAPI/.env/.git metadata probe",
		CNDescription: "针对 Actuator、OpenAPI、.env、.git 等调试或敏感元数据端点的探测请求",
	},
	ReqWebhookRPC: {
		Name: ReqWebhookRPC, CNName: "Webhook 或 RPC 调用", Category: "request",
		Description:   "Webhook callback, GraphQL, or JSON-RPC/MCP invocation",
		CNDescription: "Webhook 事件回调、GraphQL 或 JSON-RPC/MCP 远程调用请求",
	},
	ReqStaticAsset: {
		Name: ReqStaticAsset, CNName: "静态资源请求", Category: "request",
		Description:   "Static frontend asset (.js, .css, image, font)",
		CNDescription: "前端静态资源访问（.js、.css、图片、字体文件）",
	},

	// --- Response Classes ---
	RespNormalAPI: {
		Name: RespNormalAPI, CNName: "正常 API 业务响应", Category: "response",
		Description:   "Normal structured JSON/API business response",
		CNDescription: "标准结构化 JSON/API 正常业务返回报文",
	},
	RespNormalPage: {
		Name: RespNormalPage, CNName: "正常页面或静态响应", Category: "response",
		Description:   "Normal HTML document or static asset response",
		CNDescription: "正常 HTML 页面渲染或静态资源返回报文",
	},
	RespAuthDenied: {
		Name: RespAuthDenied, CNName: "认证质询或权限拒绝", Category: "response",
		Description:   "Authentication challenge or access denied (401/403/login redirect)",
		CNDescription: "未授权访问拦截或登录跳转响应（401/403）",
	},
	RespBizError: {
		Name: RespBizError, CNName: "常规业务校验错误", Category: "response",
		Description:   "Expected client validation or 404 not-found response",
		CNDescription: "预期的客户端参数校验提示或 404 资源不存在响应",
	},
	RespStackTraceLeak: {
		Name: RespStackTraceLeak, CNName: "异常堆栈与数据库报错泄露", Category: "response", IsAttack: true, Severity: 3,
		CWE: "CWE-209", AttackID: "T1082", AttackTactic: "TA0007",
		Description:   "Unhandled exception stack trace, SQL error, or framework debug page",
		CNDescription: "未捕获的框架异常调用栈、SQL 语法报错详情或调试页面信息泄露",
	},
	RespSecretConfigLeak: {
		Name: RespSecretConfigLeak, CNName: "密钥与敏感配置泄露", Category: "response", IsAttack: true, Severity: 4,
		CWE: "CWE-200", AttackID: "T1552.001", AttackTactic: "TA0006",
		Description:   "Exposed .env, cloud access keys, private keys, or sensitive config",
		CNDescription: "响应中暴露 .env 环境变量、云厂商 AK/SK、私钥证书或数据库连接串",
	},
	RespDirListing: {
		Name: RespDirListing, CNName: "Web 目录列表暴露", Category: "response", IsAttack: true, Severity: 2,
		CWE: "CWE-548", AttackID: "T1083", AttackTactic: "TA0007",
		Description:   "Exposed web server directory listing",
		CNDescription: "Web 服务器开启目录浏览导致服务器文件结构列表泄露",
	},
	RespCmdEcho: {
		Name: RespCmdEcho, CNName: "系统命令执行回显", Category: "response", IsAttack: true, Severity: 4,
		CWE: "CWE-78", AttackID: "T1059", AttackTactic: "TA0002",
		Description:   "OS command execution output (/etc/passwd, uid=0, ipconfig/whoami echo)",
		CNDescription: "响应体包含操作系统命令执行输出（如 /etc/passwd、uid=0、whoami/ipconfig 回显）",
	},
	RespAbnormalDump: {
		Name: RespAbnormalDump, CNName: "异常大批量数据倾泻", Category: "response", IsAttack: true, Severity: 3,
		CWE: "CWE-359", AttackID: "T1005", AttackTactic: "TA0009",
		Description:   "Abnormally large structured record dump relative to request",
		CNDescription: "相对请求体出现异常放大的批量结构化敏感记录倾泻响应",
	},

	// --- Bidirectional Traffic Classes ---
	TfcNormalUser: {
		Name: TfcNormalUser, CNName: "正常用户浏览流量", Category: "traffic",
		Description:   "Normal interactive web browsing traffic",
		CNDescription: "正常浏览器交互式 Web 访问流量",
	},
	TfcNormalAPIClient: {
		Name: TfcNormalAPIClient, CNName: "正常程序化 API 调用", Category: "traffic",
		Description:   "Normal programmatic API client interaction",
		CNDescription: "正常微服务、移动端 SDK 或标准 API 客户端交互流量",
	},
	TfcReconScan: {
		Name: TfcReconScan, CNName: "自动化目录与漏洞扫描", Category: "traffic", IsAttack: true, Severity: 2,
		CWE: "CWE-200", AttackID: "T1595", AttackTactic: "TA0043",
		Description:   "Automated vulnerability / directory reconnaissance scan",
		CNDescription: "自动化扫描器对目录、隐藏文件或脆弱端点的批量测绘探测",
	},
	TfcCredentialBrute: {
		Name: TfcCredentialBrute, CNName: "凭据爆破与撞库攻击", Category: "traffic", IsAttack: true, Severity: 3,
		CWE: "CWE-307", AttackID: "T1110", AttackTactic: "TA0006",
		Description:   "Authentication credential brute-force or stuffing attempt",
		CNDescription: "针对登录或认证端点的密码暴力破解与凭据撞库流量",
	},
	TfcExploitBlocked: {
		Name: TfcExploitBlocked, CNName: "漏洞利用尝试（已被拦截/拒绝）", Category: "traffic", IsAttack: true, Severity: 3,
		CWE: "CWE-693", AttackID: "T1190", AttackTactic: "TA0001",
		Description:   "Inbound exploit payload rejected or blocked by target (4xx/blocked)",
		CNDescription: "入站携带恶意漏洞利用载荷，但被目标服务或网关以 4xx/拒绝响应阻断",
	},
	TfcExploitSucceeded: {
		Name: TfcExploitSucceeded, CNName: "高危漏洞利用成功闭环", Category: "traffic", IsAttack: true, Severity: 4,
		CWE: "CWE-94", AttackID: "T1190", AttackTactic: "TA0001",
		Description:   "Confirmed/High-risk compromise: inbound exploit coupled with command echo or error/data dump",
		CNDescription: "入站漏洞利用载荷与出站命令回显、报错注入回显或敏感数据倾泻形成闭环",
	},
	TfcSensitiveLeak: {
		Name: TfcSensitiveLeak, CNName: "敏感数据或凭据外泄流量", Category: "traffic", IsAttack: true, Severity: 4,
		CWE: "CWE-200", AttackID: "T1552", AttackTactic: "TA0006",
		Description:   "Sensitive config, secret, stack trace, or bulk record disclosure",
		CNDescription: "双向交互中发生敏感配置、密钥凭据、异常堆栈或批量数据泄露",
	},
	TfcAIAgentProbe: {
		Name: TfcAIAgentProbe, CNName: "自主 AI 智能体探测流量", Category: "traffic", IsAttack: true, Severity: 3,
		CWE: "CWE-284", AttackID: "T1595.002", AttackTactic: "TA0043",
		Description:   "Autonomous AI agent probing metadata/debug/API endpoints with non-browser fingerprint",
		CNDescription: "具备非浏览器指纹的自主 AI 智能体对元数据、调试接口与 API 的定向探测",
	},

	// --- Transport / TLS / Session / Raw Protocol Wire Classes (256d PVec4x) ---
	WireNormal: {
		Name: WireNormal, CNName: "正常传输层会话", Category: "wire",
		Description:   "Normal TCP/TLS/HTTP session transport behavior",
		CNDescription: "正常的 TCP/TLS/HTTP 会话时序与传输层交互行为",
	},
	WireFragmentBypass: {
		Name: WireFragmentBypass, CNName: "TCP 微小分片与微块传输绕过", Category: "wire", IsAttack: true, Severity: 3,
		CWE: "CWE-444", AttackID: "T1027", AttackTactic: "TA0005",
		Description:   "Tiny TCP segmentation or 1-byte HTTP chunked transfer WAF/IDS evasion",
		CNDescription: "利用超小 TCP 分段或 1 字节 HTTP Chunked 拆分逃逸 WAF/IDS 特征检测",
	},
	WireC2Beacon: {
		Name: WireC2Beacon, CNName: "C2 远控心跳信标通道", Category: "wire", IsAttack: true, Severity: 4,
		CWE: "CWE-506", AttackID: "T1071.001", AttackTactic: "TA0011",
		Description:   "Periodic low-jitter C2 heartbeat beacon or DGA/self-signed TLS channel",
		CNDescription: "低抖动周期性远控心跳回连、DGA 随机域名或异常自签名 TLS 隐蔽通信",
	},
	WireDNSTunnel: {
		Name: WireDNSTunnel, CNName: "DNS 隐蔽隧道与数据外带", Category: "wire", IsAttack: true, Severity: 4,
		CWE: "CWE-300", AttackID: "T1071.004", AttackTactic: "TA0011",
		Description:   "High-entropy long-label DNS covert tunnel / data exfiltration",
		CNDescription: "高信息熵超长子域标签的 DNS 隐蔽命令控制或数据外传隧道",
	},
	WireSlowDoS: {
		Name: WireSlowDoS, CNName: "慢速连接耗尽攻击 (SlowDoS)", Category: "wire", IsAttack: true, Severity: 3,
		CWE: "CWE-400", AttackID: "T1499.001", AttackTactic: "TA0040",
		Description:   "Slowloris / RUDY / zero-window connection exhaustion attack",
		CNDescription: "Slowloris / RUDY 慢速发包或 TCP 零窗口持久化连接资源耗尽攻击",
	},
	WireRawProtoExploit: {
		Name: WireRawProtoExploit, CNName: "原生二进制/明文服务直连利用", Category: "wire", IsAttack: true, Severity: 4,
		CWE: "CWE-306", AttackID: "T1210", AttackTactic: "TA0008",
		Description:   "Direct binary/cleartext service exploitation (Redis RESP, JRMP/RMI, JDWP, SMB, MySQL, SOCKS)",
		CNDescription: "针对 Redis RESP、Java JRMP/RMI、JDWP、SMB、MySQL 或 SOCKS 的底层协议直接利用",
	},
	WireReconSweep: {
		Name: WireReconSweep, CNName: "高频端口与多路径横向测绘", Category: "wire", IsAttack: true, Severity: 2,
		CWE: "CWE-200", AttackID: "T1046", AttackTactic: "TA0007",
		Description:   "High-burst SYN/RST port scan or high-4xx multi-path enumeration sweep",
		CNDescription: "高突发 SYN/RST 端口扫描或高 4xx 错误率的多路径横向枚举探测",
	},
	WireHighFreqFuzzer: {
		Name: WireHighFreqFuzzer, CNName: "高频参数变异 Fuzz 攻击源", Category: "wire", IsAttack: true, Severity: 4,
		CWE: "CWE-307", AttackID: "T1190", AttackTactic: "TA0001",
		Description:   "High-frequency active attacker: rapid same-endpoint payload mutation fuzzing, multi-CWE probing, or spoofed UA/TLS storm",
		CNDescription: "同端点高频载荷变异 Fuzzing、跨多类 CWE 密集试探或伪造浏览器 UA 的自动化扫描风暴",
	},
	WireAIAgentSession: {
		Name: WireAIAgentSession, CNName: "自主大模型黑客渗透会话", Category: "wire", IsAttack: true, Severity: 3,
		CWE: "CWE-284", AttackID: "T1595.002", AttackTactic: "TA0043",
		Description:   "Autonomous LLM hacker session: inference-like think pauses coupled with clue-following jumps",
		CNDescription: "呈现大模型推理思考停顿节奏并结合响应隐藏线索定向追击的自主 AI 渗透会话",
	},
}

// LookupClassMeta returns the built-in ClassMeta for a known class name,
// or a default custom ClassMeta if the label is user-defined.
func LookupClassMeta(name string) ClassMeta {
	if m, ok := builtinTaxonomy[name]; ok {
		return m
	}
	return ClassMeta{Name: name, Category: "custom"}
}

// EnrichClassMeta fills any missing Chinese names/descriptions or CWE/ATT&CK mappings
// from builtinTaxonomy without overwriting explicitly customized non-empty fields.
func EnrichClassMeta(meta ClassMeta) ClassMeta {
	b, ok := builtinTaxonomy[meta.Name]
	if !ok {
		if meta.CNName == "" {
			meta.CNName = meta.Name
		}
		if meta.CNDescription == "" && meta.Description != "" {
			meta.CNDescription = meta.Description
		}
		return meta
	}
	if meta.CNName == "" {
		meta.CNName = b.CNName
	}
	if meta.CNDescription == "" {
		meta.CNDescription = b.CNDescription
	}
	if meta.Description == "" {
		meta.Description = b.Description
	}
	if meta.Category == "" {
		meta.Category = b.Category
	}
	if meta.CWE == "" {
		meta.CWE = b.CWE
	}
	if meta.AttackID == "" {
		meta.AttackID = b.AttackID
	}
	if meta.AttackTactic == "" {
		meta.AttackTactic = b.AttackTactic
	}
	if meta.Severity == 0 && b.Severity > 0 {
		meta.Severity = b.Severity
	}
	return meta
}

// ATTACKTechniqueInfo describes a MITRE ATT&CK technique used for lazy on-demand enrichment.
type ATTACKTechniqueInfo struct {
	ID                  string `json:"id"`
	Name                string `json:"name"`
	CNName              string `json:"cn_name"`
	KillChainCN         string `json:"kill_chain_cn"`
	DefaultMitigationCN string `json:"default_mitigation_cn"`
}

// ATTACKTacticInfo describes a MITRE ATT&CK tactic used for lazy on-demand enrichment.
type ATTACKTacticInfo struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	CNName string `json:"cn_name"`
}

var builtinATTACKTechniques = map[string]ATTACKTechniqueInfo{
	"T1190": {
		ID: "T1190", Name: "Exploit Public-Facing Application", CNName: "利用面向公众的应用程序漏洞",
		KillChainCN:         "武器投递与边界突破 (Initial Access)",
		DefaultMitigationCN: "强化参数化输入校验与类型白名单，隔离高危反序列化/JNDI/模板解析能力，并联动 WAF/RASP 精准规则阻断。",
	},
	"T1059": {
		ID: "T1059", Name: "Command and Scripting Interpreter", CNName: "命令与脚本解释器执行",
		KillChainCN:         "载荷执行 (Execution)",
		DefaultMitigationCN: "禁止将用户输入拼接至 OS Shell 或 LLM 系统指令模板，改用安全参数数组 API、沙箱权限隔离与命令白名单。",
	},
	"T1059.007": {
		ID: "T1059.007", Name: "JavaScript", CNName: "JavaScript",
		KillChainCN:         "客户端载荷执行 (Execution)",
		DefaultMitigationCN: "严格实施上下文输出编码（HTML/Attr/JS）、启用严格 CSP 策略并禁止内联脚本与危险 DOM 汇点（innerHTML/eval）。",
	},
	"T1083": {
		ID: "T1083", Name: "File and Directory Discovery", CNName: "文件与目录遍历发现",
		KillChainCN:         "主机信息发现 (Discovery)",
		DefaultMitigationCN: "规范化路径并校检基准根目录前缀，禁用 Web 目录索引与符号链接穿透，剥离敏感配置文件的静态可读权限。",
	},
	"T1090": {
		ID: "T1090", Name: "Proxy", CNName: "代理",
		KillChainCN:         "内网穿透与命令控制 (C2 / SSRF)",
		DefaultMitigationCN: "禁止业务接口访问云元数据 IP（169.254.169.254）及内网私网网段，限制仅允许 http/https 并强制目标域名白名单。",
	},
	"T1005": {
		ID: "T1005", Name: "Data from Local System", CNName: "从本地系统窃取数据",
		KillChainCN:         "本地敏感数据收集 (Collection)",
		DefaultMitigationCN: "全局禁用 XML 外部实体与 DTD 声明（disallow-doctype-decl），对批量导出接口施加行级配额与脱敏策略。",
	},
	"T1505.003": {
		ID: "T1505.003", Name: "Web Shell", CNName: "服务端 WebShell 后门植入与代码执行",
		KillChainCN:         "持久化驻留与控制 (Persistence)",
		DefaultMitigationCN: "排查可疑上传目录与动态脚本文件（PHP/JSP/ASPX），禁用运行时代码 eval/反序列化加载并审计异常 200 POST 加密信道。",
	},
	"T1566.002": {
		ID: "T1566.002", Name: "Spearphishing Link", CNName: "鱼叉式钓鱼链接",
		KillChainCN:         "初始诱导与跳转劫持 (Initial Access)",
		DefaultMitigationCN: "对跳转目标与 OAuth redirect_uri 执行严格 Host 白名单校验，拒绝 //、\\ 及未知协议相对路径跳转。",
	},
	"T1550.001": {
		ID: "T1550.001", Name: "Application Access Token", CNName: "应用访问令牌",
		KillChainCN:         "横向移动 (Lateral Movement)",
		DefaultMitigationCN: "服务端强制固定 JWT 验签算法（拒绝 alg:none 与非预期 HMAC/RSA 切换），校验 iss/aud/exp 并校验令牌吊销列表。",
	},
	"T1027": {
		ID: "T1027", Name: "Obfuscated Files or Information", CNName: "多层编码混淆与分片规避检测",
		KillChainCN:         "隐蔽活动 (Stealth)",
		DefaultMitigationCN: "在网关前哨执行统一多层解码规范化与 HTTP 流重组，拦截非标准畸形编码、微小分片及超长高熵异常载荷。",
	},
	"T1595": {
		ID: "T1595", Name: "Active Scanning", CNName: "主动漏洞与目录测绘扫描",
		KillChainCN:         "主动侦察 (Reconnaissance)",
		DefaultMitigationCN: "针对高 4xx/404 比率来源启用动态限流、行为挑战与扫描器指纹阻断，收敛冗余测试路由暴露面。",
	},
	"T1595.002": {
		ID: "T1595.002", Name: "Vulnerability Scanning", CNName: "自动化漏洞扫描与智能体元数据探测",
		KillChainCN:         "定向资产与脆弱性测绘 (Reconnaissance)",
		DefaultMitigationCN: "禁止公网暴露 .git/.env/Actuator/Swagger/MCP 调试端点，对非浏览器高频探针及 AI 渗透会话施加认证与限流管控。",
	},
	"T1082": {
		ID: "T1082", Name: "System Information Discovery", CNName: "系统环境与堆栈报错信息发现",
		KillChainCN:         "环境侦察与信息收集 (Discovery)",
		DefaultMitigationCN: "关闭生产环境框架调试模式与详尽 SQL/异常堆栈回显，统一返回脱敏错误码并在内部日志追踪细节。",
	},
	"T1552": {
		ID: "T1552", Name: "Unsecured Credentials", CNName: "非安全凭据与密钥配置泄露",
		KillChainCN:         "凭据访问 (Credential Access)",
		DefaultMitigationCN: "立即排查并下线暴露密钥/配置文件，轮换泄露 AK/SK/DB 凭据，并在响应审计层开启敏感正则拦截与告警。",
	},
	"T1552.001": {
		ID: "T1552.001", Name: "Credentials In Files", CNName: "文件中明文凭据与 .env 配置泄露",
		KillChainCN:         "凭据窃取 (Credential Access)",
		DefaultMitigationCN: "从 Web 根目录移除 .env/.yml/私钥文件，接入 KMS 密钥托管并立即轮换疑似泄露的所有云凭据与数据库口令。",
	},
	"T1110": {
		ID: "T1110", Name: "Brute Force", CNName: "口令暴力破解与凭据撞库",
		KillChainCN:         "凭据爆破 (Credential Access)",
		DefaultMitigationCN: "在登录与令牌接口强制部署单源速率限制、账号锁定退避、多因素认证（MFA）及连续认证失败风控告警。",
	},
	"T1071.001": {
		ID: "T1071.001", Name: "Web Protocols", CNName: "基于 Web/TLS 协议的 C2 隐蔽信标通信",
		KillChainCN:         "命令与控制信道 (Command & Control)",
		DefaultMitigationCN: "排查对应内网主机的异常常驻进程与外联，阻断周期性低抖动/自签名 TLS 信标与 DGA 域名出网。",
	},
	"T1071.004": {
		ID: "T1071.004", Name: "DNS", CNName: "DNS 隐蔽隧道命令控制与外带",
		KillChainCN:         "命令与控制与隐蔽外传 (Command & Control)",
		DefaultMitigationCN: "限制内网节点直连外部未知 DNS 解析器，对超长高熵 TXT/NULL/CNAME 子域查询进行阻断与溯源。",
	},
	"T1499.001": {
		ID: "T1499.001", Name: "OS Exhaustion Flood", CNName: "慢速连接耗尽与拒绝服务 (SlowDoS)",
		KillChainCN:         "可用性破坏 (Impact)",
		DefaultMitigationCN: "在反向代理/负载均衡缩短读取请求头与空闲连接超时（read_timeout），限制单源并发半开连接上限。",
	},
	"T1210": {
		ID: "T1210", Name: "Exploitation of Remote Services", CNName: "远程底层二进制/明文服务直连利用",
		KillChainCN:         "横向移动与内网利用 (Lateral Movement)",
		DefaultMitigationCN: "收紧 Redis/JRMP/JDWP/SMB/MySQL 等服务监听边界与鉴权隔离，禁止未授权高危端口直接暴露。",
	},
	"T1046": {
		ID: "T1046", Name: "Network Service Discovery", CNName: "网络服务端口与拓扑横向扫描",
		KillChainCN:         "网络服务发现 (Discovery)",
		DefaultMitigationCN: "在边界防火墙与主机安全组收敛非必需开放端口，封禁突发 SYN/RST 扫描源 IP。",
	},
}

var builtinATTACKTactics = map[string]ATTACKTacticInfo{
	"TA0042": {ID: "TA0042", Name: "Resource Development", CNName: "资源开发"},
	"TA0001": {ID: "TA0001", Name: "Initial Access", CNName: "初始访问"},
	"TA0002": {ID: "TA0002", Name: "Execution", CNName: "代码/命令执行"},
	"TA0003": {ID: "TA0003", Name: "Persistence", CNName: "持久化驻留"},
	"TA0004": {ID: "TA0004", Name: "Privilege Escalation", CNName: "权限提升"},
	"TA0005": {ID: "TA0005", Name: "Stealth", CNName: "隐蔽活动"},
	"TA0112": {ID: "TA0112", Name: "Defense Impairment", CNName: "防御能力削弱"},
	"TA0006": {ID: "TA0006", Name: "Credential Access", CNName: "凭据访问"},
	"TA0007": {ID: "TA0007", Name: "Discovery", CNName: "信息发现"},
	"TA0008": {ID: "TA0008", Name: "Lateral Movement", CNName: "横向移动"},
	"TA0009": {ID: "TA0009", Name: "Collection", CNName: "数据收集"},
	"TA0010": {ID: "TA0010", Name: "Exfiltration", CNName: "数据外传"},
	"TA0011": {ID: "TA0011", Name: "Command and Control", CNName: "命令与控制"},
	"TA0040": {ID: "TA0040", Name: "Impact", CNName: "影响破坏"},
	"TA0043": {ID: "TA0043", Name: "Reconnaissance", CNName: "主动侦察"},
}

// These are follow-up data sources for a family-level mapping. A prediction only
// contains the observations supplied to the model.
func verificationForClass(label string) string {
	switch label {
	case ClassReconScanner, TfcReconScan, ReqDebugMetadata, TfcAIAgentProbe:
		return "关联入口日志中的来源、时间窗、请求范围与响应状态，并核对授权扫描清单。客户端可自行填写 User-Agent。"
	case ClassAuthTamper, TfcCredentialBrute:
		return "关联身份提供方的登录、令牌验证和审计结果，使用脱敏的主体与会话标识核对授权结果。"
	case ClassCodeWebShell, ClassCMDi, RespCmdEcho:
		return "按请求时间关联服务器进程创建、父子进程和文件变更记录，核对部署工单。"
	case ClassSSRF, ClassOpenRedirect:
		return "核对服务端响应与重定向目标，并关联同一请求的 DNS、代理和出站连接记录。"
	case ClassPromptInjection:
		return "核对应用的指令来源、工具授权决策与实际调用记录，区分输入文本与执行结果。"
	case ClassDLPSecretPII:
		return "核对凭据或个人敏感字段的传输加密、脱敏策略与授权范围，必要时立即轮换暴露密钥并审计访问链路。"
	case WireC2Beacon, WireDNSTunnel:
		return "按主机与时间窗关联 DNS、代理和流量记录，核对连接进程与正常业务基线。"
	case WireReconSweep:
		return "按来源主机和时间窗检查目标地址与端口的分布，并核对资产发现任务和授权运维清单。"
	default:
		return "按请求或会话标识关联应用审计记录和处置结果，核对是否出现了与预测家族一致的行为。"
	}
}

type cweKnowledge struct {
	NameCN       string
	MitigationCN string
}

var builtinCWEKnowledge = map[string]cweKnowledge{
	"CWE-89":   {NameCN: "SQL 命令特殊元素中和不当（SQL 注入）", MitigationCN: "全部 SQL 执行改用参数化预编译语句（PreparedStatement），禁止字符串直接拼接用户输入。"},
	"CWE-79":   {NameCN: "网页生成过程中输入中和不当（跨站脚本 XSS）", MitigationCN: "按 HTML/属性/JS/URL 上下文执行严格转义输出，配置严格 CSP 与 HttpOnly Cookie。"},
	"CWE-78":   {NameCN: "操作系统命令特殊元素中和不当（OS 命令注入）", MitigationCN: "避免调用系统 Shell，改用非 Shell 的参数列表 API 并对命令及参数实施严格白名单校验。"},
	"CWE-22":   {NameCN: "路径限制于受限目录不当（路径遍历）", MitigationCN: "使用 filepath.Clean / realpath 解析真实路径并验证其严格位于授权根目录内，禁止 ../ 及空字节。"},
	"CWE-1336": {NameCN: "模板引擎特殊元素中和不当（SSTI）", MitigationCN: "切勿将用户输入作为模板源码编译渲染，开启模板引擎沙箱并限制高危反射类访问。"},
	"CWE-918":  {NameCN: "服务端请求伪造（SSRF）", MitigationCN: "实施出网目标域名与端口白名单，解析后拦截回环、内网私网及云元数据 169.254.169.254 地址。"},
	"CWE-502":  {NameCN: "不可信数据反序列化", MitigationCN: "避免对不可信输入反序列化，改用安全 JSON Schema 校验或启用严格反序列化类白名单（AutoType 禁用）。"},
	"CWE-917":  {NameCN: "表达式语言注入（JNDI / EL 注入）", MitigationCN: "升级日志/表达式组件（禁止 JNDI 远程类加载），在写入日志与渲染前过滤或禁用 ${...} 查找语法。"},
	"CWE-611":  {NameCN: "XML 外部实体引用限制不当（XXE）", MitigationCN: "在 XML 解析器中显式禁用 DOCTYPE 声明及外部通用/参数实体解析。"},
	"CWE-94":   {NameCN: "代码生成控制不当（动态代码注入 / WebShell）", MitigationCN: "禁止将不可信数据传入 eval/assert/动态编译执行入口，审计上传目录并限制脚本执行权限。"},
	"CWE-943":  {NameCN: "数据查询逻辑特殊元素中和不当（NoSQL / LDAP 注入）", MitigationCN: "拒绝客户端传入 $ne/$where 等对象操作符，对输入标量强制类型约束并转义 LDAP 特殊字符。"},
	"CWE-113":  {NameCN: "HTTP 响应拆分中的 CRLF 特殊字符中和不当", MitigationCN: "在写入任何 HTTP Header 值与重定向地址前剥离或拒绝 \\r、\\n 及编码变体（%0d/%0a）。"},
	"CWE-601":  {NameCN: "URL 重定向至不可信站点（开放重定向）", MitigationCN: "使用站内相对路径白名单或精确主机名白名单校检跳转目标，拒绝协议相对地址与反斜杠混淆。"},
	"CWE-287":  {NameCN: "身份认证不当（JWT/凭据篡改）", MitigationCN: "服务端强制指定校验算法并验证签名有效性，拒绝 alg:none 与未签名特权令牌。"},
	"CWE-1427": {NameCN: "大语言模型输入中的提示词或指令注入控制不当", MitigationCN: "严格隔离系统提示词与外部非信任文档/用户输入，对智能体敏感工具调用增加人工确认或权限边界。"},
	"CWE-693":  {NameCN: "保护机制失效（多层混淆绕过 / 防护削弱）", MitigationCN: "在检测前置阶段执行一致化多重解码规范化，拦截超过常规嵌套深度的编码与高熵混淆流量。"},
	"CWE-200":  {NameCN: "敏感信息暴露给未授权参与者", MitigationCN: "关闭生产环境调试与元数据接口（.env/.git/actuator），过滤响应体敏感配置、密钥与目录索引。"},
	"CWE-209":  {NameCN: "错误信息中包含敏感信息（堆栈/SQL 报错泄露）", MitigationCN: "向客户端返回通用错误提示，禁用详尽框架异常堆栈与数据库错误信息直接输出。"},
	"CWE-548":  {NameCN: "通过目录列表暴露信息", MitigationCN: "在 Nginx/Apache/应用网关配置中全局关闭 autoindex 目录浏览开关。"},
	"CWE-359":  {NameCN: "个人隐私或敏感数据保护不当（异常批量倾泻）", MitigationCN: "对查询分页上限与响应体体积强制约束，执行字段级脱敏与越权数据访问审计。"},
	"CWE-307":  {NameCN: "认证尝试限制不当（高频爆破 / Fuzzing）", MitigationCN: "部署单 IP/账号频控、验证码挑战及多维度 CWE 高频扫描自动阻断策略。"},
	"CWE-284":  {NameCN: "访问控制不当（自动化或 AI 智能体越权探测）", MitigationCN: "强制关键 API 接口鉴权校验，针对自动化非浏览器及 AI 推理会话实行更严格的访问控制。"},
	"CWE-444":  {NameCN: "HTTP 请求/响应走私与解析不一致", MitigationCN: "统一前后端对 Content-Length 与 Transfer-Encoding 解析规范，拒绝多份冲突长度头与极小微块分片。"},
	"CWE-506":  {NameCN: "嵌入式恶意代码或隐蔽 C2 通信信道", MitigationCN: "下线并取证存在周期性信标或异常 TLS 通道的失陷主机，阻断 C2 出站回连域名与 IP。"},
	"CWE-300":  {NameCN: "信道可信验证不足 / DNS 隐蔽隧道外带", MitigationCN: "收敛内网 DNS 出网路径并审计高熵超长子域查询，封堵 DNS 隐蔽通信隧道。"},
	"CWE-400":  {NameCN: "不受控的资源消耗（慢速连接耗尽 SlowDoS）", MitigationCN: "配置严格的请求头读取超时与单 IP 最大慢速连接数阈值。"},
	"CWE-306":  {NameCN: "关键功能缺少身份认证（底层协议未授权访问）", MitigationCN: "对 Redis/JDWP/JRMP/SMB 等服务启用强身份认证与网络访问控制列表，禁止公网裸露。"},
}

// LookupATTACKTechnique resolves Chinese & kill-chain details for a MITRE ATT&CK technique ID (e.g. "T1190").
func LookupATTACKTechnique(id string) ATTACKTechniqueInfo {
	if info, ok := builtinATTACKTechniques[id]; ok {
		return info
	}
	if id == "" {
		return ATTACKTechniqueInfo{}
	}
	return ATTACKTechniqueInfo{
		ID:                  id,
		Name:                id,
		CNName:              "MITRE ATT&CK 技术 (" + id + ")",
		KillChainCN:         "未知/自定义攻击阶段",
		DefaultMitigationCN: "结合白盒触发特征与上下文载荷内容执行深入人工核验，并收敛相关接口暴露面。",
	}
}

// LookupATTACKTactic resolves Chinese details for a MITRE ATT&CK tactic ID (e.g. "TA0001").
func LookupATTACKTactic(id string) ATTACKTacticInfo {
	if info, ok := builtinATTACKTactics[id]; ok {
		return info
	}
	if id == "" {
		return ATTACKTacticInfo{}
	}
	return ATTACKTacticInfo{ID: id, Name: id, CNName: id}
}

// LookupCWECN returns the Chinese CWE weakness name and remediation advice for a CWE ID (e.g. "CWE-89").
func LookupCWECN(cwe string) (nameCN, mitigationCN string) {
	if k, ok := builtinCWEKnowledge[cwe]; ok {
		return k.NameCN, k.MitigationCN
	}
	if cwe == "" {
		return "", ""
	}
	return cwe, "对不可信输入执行严格白名单校验、上下文编码输出及最小权限隔离。"
}

// AllAttackPayloadClasses returns the 17 canonical attack & recon payload class names.
func AllAttackPayloadClasses() []string {
	return []string{
		ClassSQLi, ClassXSS, ClassCMDi, ClassPathTraversal,
		ClassSSTI, ClassSSRF, ClassDeserialization, ClassJNDI,
		ClassXXE, ClassCodeWebShell, ClassNoSQLiLDAPi, ClassCRLF,
		ClassOpenRedirect, ClassAuthTamper, ClassPromptInjection, ClassSuspiciousObfusc,
		ClassReconScanner,
	}
}

// AllBenignPayloadClasses returns the 12 canonical benign payload class names (all IsAttack=false, No-CWE).
func AllBenignPayloadClasses() []string {
	return []string{
		ClassBenignNumeric, ClassBenignAlphaIdent, ClassBenignHashUUID, ClassBenignTokenB64,
		ClassBenignStructured, ClassBenignURIPath, ClassBenignCodeJS, ClassBenignMarkupDoc, ClassBenignNaturalText,
		ClassBenignRegexRule, ClassBenignConfigLog, ClassBenignCrawlerBot,
	}
}
