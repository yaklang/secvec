package secvec

import (
	"fmt"
	"sync"

	"github.com/yaklang/minirehs/ragel"
)

// httpWireFlagIDs holds HTTP wire-layer structural & transport scanning flags
// used exclusively by http_flow.go and http_deobfuscate.go (kept cleanly
// separated from the single-walk payload/document embedding Ragel pipeline).
type httpWireFlagIDs struct {
	polyglotMagic  ragel.FlagID
	hostSSRFOrOAST ragel.FlagID
	bodyFormDisp   ragel.FlagID
	bodyDispHdr    ragel.FlagID
	bodyFilename   ragel.FlagID
	bodyRPCQuery   ragel.FlagID
	bodyQueryKey   ragel.FlagID
	protoPollute   ragel.FlagID
	sqlKeyOrDotDot ragel.FlagID
	sqlInsertInto  ragel.FlagID
	htmlHeadOrBody ragel.FlagID
}

func compileHTTPWireProgram() (*ragel.Program, httpWireFlagIDs) {
	b := ragel.NewBuilder()
	var f httpWireFlagIDs

	f.polyglotMagic = b.Flag("hw_polyglot_magic")
	b.RuleFlag(f.polyglotMagic, b.Lit("<?"))
	b.RuleFlag(f.polyglotMagic, b.Lit("<%"))
	b.RuleFlag(f.polyglotMagic, ciLitGroupNoGate(b, "<script", "<svg", "<!entity", "${jndi:", "__halt_compiler"))

	f.hostSSRFOrOAST = b.Flag("hw_host_ssrf_oast")
	b.RuleFlag(f.hostSSRFOrOAST, ciLitGroupNoGate(b,
		"169.254.", "100.100.100.200", "metadata.google", "oast.", "interact.sh", "burpcollaborator", "dnslog.",
	))
	f.bodyFormDisp = b.Flag("hw_body_form_disp")
	b.RuleFlag(f.bodyFormDisp, b.LitI("content-disposition: form-data"))
	f.bodyDispHdr = b.Flag("hw_body_disp_hdr")
	b.RuleFlag(f.bodyDispHdr, b.LitI("content-disposition:"))
	f.bodyFilename = b.Flag("hw_body_filename")
	b.RuleFlag(f.bodyFilename, b.LitI("filename="))
	f.bodyRPCQuery = b.Flag("hw_body_rpc_query")
	b.RuleFlag(f.bodyRPCQuery, ciLitGroupNoGate(b,
		"\"jsonrpc\"", "\"query\":\"query", "\"query\":\"mutation", "\"query\": \"query", "\"operationname\"",
	))
	f.bodyQueryKey = b.Flag("hw_body_query_key")
	b.RuleFlag(f.bodyQueryKey, b.LitI("\"query\""))
	f.protoPollute = b.Flag("hw_proto_pollute")
	b.RuleFlag(f.protoPollute, ciLitGroupNoGate(b, "__proto__", "constructor"))
	f.sqlKeyOrDotDot = b.Flag("hw_sql_key_dotdot")
	b.RuleFlag(f.sqlKeyOrDotDot, b.Lit(".."))
	b.RuleFlag(f.sqlKeyOrDotDot, ciLitGroupNoGate(b, "union", "select"))
	f.sqlInsertInto = b.Flag("hw_sql_insert_into")
	b.RuleFlag(f.sqlInsertInto, b.LitI("insert into "))
	f.htmlHeadOrBody = b.Flag("hw_html_head_body")
	b.RuleFlag(f.htmlHeadOrBody, ciLitGroupNoGate(b, "<head", "<body"))

	prog, err := b.Compile()
	if err != nil {
		panic("secvec: failed to compile minirehs/ragel http wire rules: " + err.Error())
	}
	if info := prog.Info(); info.NumAlwaysOn != 0 {
		panic(fmt.Sprintf("secvec: httpWireProg invariant violated: NumAlwaysOn=%d", info.NumAlwaysOn))
	}
	return prog, f
}

func acquirePoolHTTPWireScratch(prog *ragel.Program, pool *sync.Pool) *ragel.Scratch {
	if v := pool.Get(); v != nil {
		return v.(*ragel.Scratch)
	}
	sc, err := prog.NewScratch()
	if err != nil {
		panic(err)
	}
	return sc
}

func (e *payloadRulesEngine) releaseHTTPWireScratch(sc *ragel.Scratch) {
	if sc != nil {
		e.httpWirePool.Put(sc)
	}
}

func (e *payloadRulesEngine) scanHTTPWireFlags(b []byte) *ragel.Scratch {
	sc := acquirePoolHTTPWireScratch(e.httpWireProg, &e.httpWirePool)
	_, _ = e.httpWireProg.ScanStream(b, 0, ragel.StreamOptions{SkipLegacyMaterialize: true}, sc)
	return sc
}

func httpHasPrefixFold(s []byte, p string) bool {
	if len(s) < len(p) {
		return false
	}
	for i := 0; i < len(p); i++ {
		if asciiLowerLUT[s[i]] != asciiLowerLUT[p[i]] {
			return false
		}
	}
	return true
}

func httpHasSuffixFold(s []byte, suf string) bool {
	if len(s) < len(suf) {
		return false
	}
	off := len(s) - len(suf)
	for i := 0; i < len(suf); i++ {
		if asciiLowerLUT[s[off+i]] != asciiLowerLUT[suf[i]] {
			return false
		}
	}
	return true
}
