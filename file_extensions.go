package secvec

// Each extension is one complete token. Some spellings intentionally
// have multiple roles. A field projection preserves every applicable bit.
const (
	extExec uint64 = 1 << iota
	extAlternate
	extPrimary
	extTail
	extMedia
	extArchive
	extASP
	extPackage
	extInner
	extExtendedPage
	extPage
	execSpellings       = "pl|sh|php|pht|asp|asa|cer|cdx|jsp|war|exe|dll|bat|cmd|msi|scr|vbs|ps1|cgi|vsi|cfm|cfc|hta|cpl|php3|php4|php5|php7|php8|phar|phps|aspx|ashx|asmx|asax|jspx|jspf|jspa|phtml"
	execExtensions      = "(?i:" + execSpellings + ")"
	alternateExtensions = "(?i:pht|asa|cer|cdx|vsi|phar|php3|php4|php5|php7|php8|phtml)"
	primarySpellings    = "pl|sh|php|asp|jsp|war|exe|cgi|vsi|cfm|cfc|aspx|ashx|asmx|asax|jspx|jspf"
	primaryExtensions   = "(?i:" + primarySpellings + ")"
	tailSpellings       = "gz|7z|xz|jpg|png|gif|bmp|ico|svg|txt|pdf|doc|xls|ppt|zip|tar|rar|htm|xml|csv|log|bak|old|tmp|jsp|php|asp|jpeg|webp|docx|xlsx|pptx|html|json|jspx|aspx|phtml"
	tailExtensions      = "(?i:" + tailSpellings + ")"
	mediaExtensions     = "(?i:gz|7z|xz|jpg|png|gif|bmp|ico|svg|txt|pdf|doc|zip|tar|rar|csv|xml|htm|bak|old|tmp|jpeg|webp|html|json|docx|xlsx)"
)
