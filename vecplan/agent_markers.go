package vecplan

import "github.com/yaklang/minirehs/ragel"

const (
	AgentScanner = iota
	AgentAutomation
	AgentSDK
	AgentMozilla
	AgentBrowser
)

var agentTerms = [...][]string{
	AgentScanner:    {"sqlmap", "nuclei", "nikto", "nmap", "masscan", "zgrab", "gobuster", "dirbuster", "ffuf", "wfuzz", "feroxbuster", "xray", "awvs", "burp", "acunetix", "nessus"},
	AgentAutomation: {"claude", "gpt", "agent", "mcp", "langchain", "python-httpx", "python-requests", "aiohttp", "go-http-client", "curl/", "wget/"},
	AgentSDK:        {"okhttp", "axios/", "prometheus/", "kube-probe/"},
	AgentMozilla:    {"mozilla/5.0"},
	AgentBrowser:    {"applewebkit", "gecko", "chrome/", "firefox/", "safari/", "edg/"},
}

func AgentTerms(i int) []string { return append([]string(nil), agentTerms[i]...) }

var agentMarkers = func() *ragel.LiteralMask {
	var terms []ragel.LiteralBit
	for bit, set := range agentTerms {
		for _, word := range set {
			terms = append(terms, ragel.LiteralBit{Bit: bit, Text: word})
		}
	}
	p, err := ragel.CompileLiteralMask(terms)
	if err != nil {
		panic(err)
	}
	return p
}()

func AgentMarkers() *ragel.LiteralMask { return agentMarkers }
