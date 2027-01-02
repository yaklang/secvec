package fieldplan

import (
	"github.com/yaklang/minirehs/ragel"
	"sync"
)

// HTTPWordPlan describes one word alphabet and both HTTP trigram tracks.
// The returned value is a copy. All referenced automata are immutable.
type HTTPWordPlan struct {
	Index             *ragel.WordPlan
	Reduce            *ragel.WordReduction
	Simple, Qualified *ragel.ExactWords
	letters           []bool
}

// Alphabetic applies to a positive, one-based Simple word ID.
func (p HTTPWordPlan) Alphabetic(id int) bool {
	return id > 0 && id <= len(p.letters) && p.letters[id-1]
}

const (
	WordBaseHit = 1 << iota
	WordPathHit
)

const (
	PairAlways = 1 << iota
	PairRepeated
	PairDots
	WordNonDigit        = 1 << 3
	WordNonLower        = 1 << 4
	WordLetters    byte = 1 << 5
	WordDigits     byte = 1 << 6
	WordUnderscore byte = 1 << 7
)

const shortActions = "(?i:id|sh|ls|nc|cp|mv|rm|dd|ps|zsh|php|env|pwd|dig|bash|pwsh|perl|ruby|curl|wget|ping|ncat|echo|uname|socat|python|whoami|getent|printf|netstat|hostname|ifconfig|ipconfig|nslookup|powershell)"

var shortActionForms = CompileWireForms(shortActions)

func ActionForms() *ragel.ASCIIClassifier { return shortActionForms }

var pairPrefix = CompileWireForms("(?i:id|ls|sh|nc|cp|mv|dd|rm|ps|vi|ln|du|df|ip|ss|ar|nm|ld|as|cc|go|py|rb|pl|js|or|in|is|on|if|do|ws|s3|gs|db)")

// Declare projections on the same token boundaries. Only the consumer
// decides whether path and separator-specific evidence is relevant.
func compileHTTPWords(base, dot *Trigrams) *ragel.WordPlan {
	spec := ragel.WordSpec{
		Stride: IdentifierStride, Code: Alphabet(), Tags: ragel.Base64WordTags(),
		Trigrams: [][]uint64{base[:], dot[:]},
		Pairs: []ragel.BytePair{
			{First: '/', Second: '/', Bits: PairAlways},
			{First: ':', Second: '/', Bits: PairAlways},
			{First: ':', Second: ':', Bits: PairAlways},
			{First: '0', Second: 'X', Bits: PairAlways},
			{First: '0', Second: 'x', Bits: PairAlways},
			{First: '.', Second: '.', Bits: PairRepeated | PairDots},
			{First: '-', Second: '-', Bits: PairRepeated},
		},
	}
	for c, id := range spec.Code {
		if c < 'a' || c > 'z' {
			spec.Tags[c] |= WordNonLower
		}
		if c < '0' || c > '9' {
			spec.Tags[c] |= WordNonDigit
		} else {
			spec.Tags[c] |= WordDigits
		}
		if id > 0 && id <= 26 {
			spec.Tags[c] |= WordLetters
		}
		if c == '_' {
			spec.Tags[c] |= WordUnderscore
		}
		if (id == 0 || id >= 37) && c != ' ' {
			spec.Count[c>>6] |= 1 << uint(c&63)
		}
	}
	return mustWordPlan(spec)
}

func mustWordPlan(spec ragel.WordSpec) *ragel.WordPlan {
	p, err := ragel.CompileWordPlan(spec)
	if err != nil {
		panic(err)
	}
	return p
}

func mustHTTPWordReduction(s ragel.WordReductionSpec) *ragel.WordReduction {
	p, err := ragel.CompileWordReduction(s)
	if err != nil {
		panic(err)
	}
	return p
}

func compileExactWords(words []string) *ragel.ExactWords {
	p, err := ragel.CompileExactWords(words)
	if err != nil {
		panic(err)
	}
	return p
}

// CompileHTTPWords builds a declaration, including the exact spelling
// classes. It has no detector or runtime policy dependency.
func CompileHTTPWords(base, dot *Trigrams, simple, qualified []string) HTTPWordPlan {
	p := HTTPWordPlan{Index: compileHTTPWords(base, dot)}
	code := Alphabet()
	if len(simple) > 0 {
		p.Simple = compileExactWords(simple)
		p.letters = make([]bool, len(simple))
		for i, word := range simple {
			if len(word) < 3 || len(word) > 48 || word[0] == '-' {
				panic("invalid HTTP word width or prefix")
			}
			alpha, has := true, false
			for j := 0; j < len(word); j++ {
				z := code[word[j]]
				if z == 0 || j > 0 && word[j] == '-' && word[j-1] == '-' {
					panic("invalid HTTP word")
				}
				alpha = alpha && z <= 26
				has = has || z <= 26
			}
			if !has {
				panic("missing HTTP word letter")
			}
			p.letters[i] = alpha
		}
	}
	if len(qualified) > 0 {
		p.Qualified = compileExactWords(qualified)
	}
	p.Reduce = mustHTTPWordReduction(ragel.WordReductionSpec{
		Exact: p.Simple, Whole: shortActionForms, Prefix: pairPrefix, Decimal: true, URLPreview: true,
	})
	return p
}

func HTTPWords() HTTPWordPlan { return httpWords() }

var httpWords = sync.OnceValue(func() HTTPWordPlan {
	base := IdentifierTable()
	var dot Trigrams
	code := Alphabet()
	set := func(tbl *Trigrams, s string, on bool) {
		if len(s) != 3 {
			panic("invalid HTTP trigram length")
		}
		a, b, c := code[s[0]], code[s[1]], code[s[2]]
		if a == 0 || b == 0 || c == 0 {
			panic("invalid HTTP trigram")
		}
		i := int(a)*IdentifierStride + int(b)
		if on {
			tbl[i] |= 1 << c
		} else {
			tbl[i] &^= 1 << c
		}
	}
	// 285/213/017 originate solely from 2852039166, 2130706433, 0177.0.0.1,
	// and 017700000001, which require evidence beyond the first three digits.
	set(&base, "285", false)
	set(&base, "213", false)
	set(&base, "017", false)

	// Pure-ident ciLitGroupNoGate prefixes that can set a wordReject flag without '.'.
	for _, pfx := range [...]string{
		"var", "ip6", "bur", "int", "ssr", "id_", "aut", "kno", "sys",
		"__c", "__m", "__s", "__g", "__b", "__i", "_me", "all", "cyc", "lip", "fre", "pro",
		"log", "sig", "sso", "lin", "jum", "got", "ret", "lea", "ext", "for", "red",
		"con", "prn", "aux", "nul", "com", "lpt",
	} {
		set(&base, pfx, true)
	}

	// Dotted gadget, OAST, config, and executable extension 3-grams applied when '.' is present.
	for _, pfx := range [...]string{
		"aes", "app", "arc", "ini", "cey", "oas", "exe", "com", "con", "pro",
		"inj", "dbm", "dns", "doc", "fre", "htt", "inf", "int", "jav", "loc", "met",
		"cnf", "ngi", "ntu", "pop", "org", "php", "pic", "pow", "pws", "run",
		"sys", "web", "win", "yam", "yml", "xml", "jso", "sel", "mod", "inn", "out",
		"cla", "clu", "svc", "bur", "mar", "bak", "old", "swp", "sav", "pem", "key",
		"env", "sql", "git", "ssh", "aws", "kub", "azu", "act", "bas", "zsh",
		"per", "rub", "cur", "wge", "pin", "nsl", "dig", "nca", "soc", "ech", "pri",
		"red", "evi", "att", "jsp", "asp", "ash", "pha", "pht", "cgi", "bat", "cmd",
		"dll", "vbs", "hta", "jar", "war", "svg", "htm", "xsl", "swf", "cfg", "tom",
		"crt", "pfx", "jks", "ori", "tmp", "tfv", "ust", "tar", "qos", "net", "fun",
	} {
		set(&dot, pfx, true)
	}

	// Exact spellings are intentional. Case expansion changes the policy.
	wordSeeds := [...]string{
		"browser", "BROWSER", "Windows", "windows", "WINDOWS", "macOS", "macos", "MACOS", "Linux",
		"linux", "LINUX", "Android", "android", "ANDROID", "iPhone", "iphone", "IPHONE", "Macintosh",
		"macintosh", "MACINTOSH", "Chrome", "chrome", "CHROME", "Safari", "safari", "SAFARI", "Firefox",
		"firefox", "FIREFOX", "Mozilla", "mozilla", "MOZILLA", "Unknown", "unknown", "UNKNOWN",
		"standard", "STANDARD", "undefined", "UNDEFINED", "Everyone", "everyone", "EVERYONE",
		"delivery", "DELIVERY", "XMLHttpRequest", "xmlhttprequest", "XMLHTTPREQUEST", "product",
		"PRODUCT", "products", "PRODUCTS", "productId", "productid", "PRODUCTID", "product_id",
		"PRODUCT_ID", "product_article_id", "PRODUCT_ARTICLE_ID", "storefront", "STOREFRONT",
		"storefront-renderer", "STOREFRONT-RENDERER", "consent", "CONSENT", "performance",
		"PERFORMANCE", "consent_performance", "CONSENT_PERFORMANCE", "default", "DEFAULT",
		"application", "APPLICATION", "enabled", "ENABLED", "disabled", "DISABLED", "active", "ACTIVE",
		"inactive", "INACTIVE", "pending", "PENDING", "completed", "COMPLETED", "success", "SUCCESS",
		"failed", "FAILED", "error", "ERROR", "warning", "WARNING", "info", "INFO", "debug", "DEBUG",
		"created", "CREATED", "updated", "UPDATED", "deleted", "DELETED", "published", "PUBLISHED",
		"archived", "ARCHIVED", "desktop", "DESKTOP", "mobile", "MOBILE", "tablet", "TABLET", "session",
		"SESSION", "token", "TOKEN", "refresh", "REFRESH", "access", "ACCESS", "client", "CLIENT",
		"server", "SERVER", "version", "VERSION", "release", "RELEASE", "production", "PRODUCTION",
		"staging", "STAGING", "development", "DEVELOPMENT", "category", "CATEGORY", "categories",
		"CATEGORIES", "collection", "COLLECTION", "collections", "COLLECTIONS", "search", "SEARCH",
		"filter", "FILTER", "sort", "SORT", "order", "ORDER", "asc", "ASC", "desc", "DESC", "offset",
		"OFFSET", "page", "PAGE", "limit", "LIMIT", "count", "COUNT", "total", "TOTAL", "currency",
		"CURRENCY", "country", "COUNTRY", "language", "LANGUAGE", "locale", "LOCALE", "timezone",
		"TIMEZONE", "region", "REGION", "channel", "CHANNEL", "platform", "PLATFORM", "source",
		"SOURCE", "medium", "MEDIUM", "campaign", "CAMPAIGN", "customer", "CUSTOMER", "account",
		"ACCOUNT", "profile", "PROFILE", "guest", "GUEST", "member", "MEMBER", "anonymous", "ANONYMOUS",
		"boolean", "BOOLEAN", "string", "STRING", "number", "NUMBER", "integer", "INTEGER", "object",
		"OBJECT", "array", "ARRAY", "true", "TRUE", "false", "FALSE", "null", "NULL", "none", "NONE",
		"surface", "SURFACE", "format", "FORMAT", "internal", "INTERNAL", "status", "STATUS", "summary",
		"SUMMARY", "content", "CONTENT", "message", "MESSAGE", "response", "RESPONSE", "request",
		"REQUEST", "web", "WEB", "direct", "DIRECT", "stable", "STABLE", "missing", "MISSING", "next",
		"NEXT", "nextgen", "NEXTGEN", "sales_channel", "SALES_CHANNEL", "OptanonConsent",
		"optanonconsent", "OPTANONCONSENT", "QuantumMetricUserID", "quantummetricuserid",
		"QUANTUMMETRICUSERID", "QuantumMetricSessionID", "quantummetricsessionid",
		"QUANTUMMETRICSESSIONID", "optimizelyEndUserId", "optimizelyenduserid", "OPTIMIZELYENDUSERID",
		"ConstructorioID_client_id", "constructorioid_client_id", "CONSTRUCTORIOID_CLIENT_ID",
		"_hjAbsoluteSessionInProgress", "_hjabsolutesessioninprogress", "_HJABSOLUTESESSIONINPROGRESS",
		"phpsessid", "JSESSIONID", "jsessionid", "startTimeUnixNano", "starttimeunixnano",
		"STARTTIMEUNIXNANO", "endTimeUnixNano", "endtimeunixnano", "ENDTIMEUNIXNANO", "traceId",
		"traceid", "TRACEID", "spanId", "spanid", "SPANID", "withOfflineChannelContent",
		"withofflinechannelcontent", "WITHOFFLINECHANNELCONTENT", "product_list_sorted",
		"PRODUCT_LIST_SORTED", "sortby_applied", "SORTBY_APPLIED", "checkout_started",
		"CHECKOUT_STARTED", "performanceClient", "performanceclient", "PERFORMANCECLIENT",
		"sdkPageView", "sdkpageview", "SDKPAGEVIEW", "pageType", "pagetype", "PAGETYPE", "TypeA",
		"typea", "TYPEA", "touchpoint", "TOUCHPOINT", "traceIdOfTheView", "traceidoftheview",
		"TRACEIDOFTHEVIEW", "the", "THE", "and", "AND", "for", "FOR", "with", "WITH", "from", "this",
		"THIS", "that", "THAT", "have", "HAVE", "will", "WILL", "your", "YOUR", "more", "MORE", "view",
		"VIEW", "home", "HOME", "shop", "SHOP", "cart", "CART", "item", "ITEM", "items", "ITEMS",
		"name", "NAME", "type", "TYPE", "data", "DATA", "time", "TIME", "date", "DATE", "user", "USER",
		"users", "USERS", "list", "LIST", "open", "OPEN", "close", "CLOSE", "click", "CLICK", "store",
		"STORE", "value", "VALUE", "codeVersion", "codeversion", "CODEVERSION", "stringValue",
		"stringvalue", "STRINGVALUE", "intValue", "intvalue", "INTVALUE", "boolValue", "boolvalue",
		"BOOLVALUE", "arrayValue", "arrayvalue", "ARRAYVALUE", "kvlistValue", "kvlistvalue",
		"KVLISTVALUE", "increment", "INCREMENT", "decrement", "DECREMENT", "algolia", "ALGOLIA",
		"clarity", "CLARITY", "register", "REGISTER", "COLLECT", "attributes", "ATTRIBUTES", "resource",
		"RESOURCE", "scopeSpans", "scopespans", "SCOPESPANS", "resourceSpans", "resourcespans",
		"RESOURCESPANS", "instrumentation", "INSTRUMENTATION", "telemetry", "TELEMETRY", "sdkVersion",
		"sdkversion", "SDKVERSION", "serviceName", "servicename", "SERVICENAME", "environment",
		"ENVIRONMENT", "deployment", "DEPLOYMENT", "operation", "OPERATION", "component", "COMPONENT",
		"instance", "INSTANCE", "namespace", "NAMESPACE", "container", "CONTAINER", "navigator",
		"NAVIGATOR", "referrer", "REFERRER", "timestamp", "TIMESTAMP", "duration", "DURATION",
		"experiment", "EXPERIMENT", "variation", "VARIATION", "treatment", "TREATMENT", "control",
		"CONTROL", "impression", "IMPRESSION", "conversion", "CONVERSION", "engagement", "ENGAGEMENT",
		"interaction", "INTERACTION", "visibility", "VISIBILITY", "viewport", "VIEWPORT", "resolution",
		"RESOLUTION", "orientation", "ORIENTATION", "connection", "CONNECTION", "bandwidth",
		"BANDWIDTH",
	}
	dotWordSeeds := [...]string{
		"ASP.NET_SessionId", "__rtbh.lid", "__rtbh.uid", "_ce.clock_data", "_ce.clock_event",
		"scarab.profile", "client.language", "entity.type", "entity.hints",
		"root.entity.type", "root.entity.hints", "root.entity.id",
		"renderer.name", "renderer.custom-metric-tags",
		"algolia.USER.token", "u.clarity.ms", "c.clarity.ms", "s.clarity.ms",
	}
	return CompileHTTPWords(&base, &dot, wordSeeds[:], dotWordSeeds[:])
})
