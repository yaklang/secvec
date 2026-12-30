//go:build minirehs_regions

package secvec

const (
	clientScannerVT = iota
	clientScannerEngine
	clientScannerPlugin
	clientFuzzer
	clientScannerSQL
	clientScannerWeb
)

var scannerUserAgents = compileTermGroups([][]string{
	clientScannerVT:     {"openvas-vt", "openvasvt", "openvas/", "; openvas)"},
	clientScannerEngine: {"nuclei - ", "nuclei/"},
	clientScannerPlugin: {"_sql_injection.nasl", ".nasl'"},
	clientFuzzer:        {"fuzz faster u fool"},
	clientScannerSQL:    {"sqlmap/"},
	clientScannerWeb:    {"nikto/"},
})
