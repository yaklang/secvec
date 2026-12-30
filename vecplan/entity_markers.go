package vecplan

import "github.com/yaklang/minirehs/ragel"

// EntityMarkers are independent flag outputs on the body lane. In
// particular the first byte is observed at the start of that same view.
type EntityMarkers struct {
	Context, Schema, Form, Delimiter, Disposition, Filename ragel.FlagID
	RPC, QueryKey, ArrayHead                                ragel.FlagID
}

func DeclareEntityMarkers(b *ragel.Builder) EntityMarkers {
	var f EntityMarkers
	f.Context = b.Flag("http_jsonld_context")
	b.RuleFlag(f.Context, b.Lit("\"@context\""))
	f.Schema = b.Flag("http_jsonld_schema")
	for _, s := range []string{"schema.org", "w3.org/ns/"} {
		b.RuleFlag(f.Schema, b.LitI(s))
	}
	f.Form = b.Flag("hw_body_form_disp")
	b.RuleFlag(f.Form, b.LitI("content-disposition: form-data"))
	f.Delimiter = b.Flag("hw_body_marker")
	b.PrefixFlag(ragel.PrefixSOI, false, f.Delimiter, "--")
	f.Disposition = b.Flag("hw_body_disp_hdr")
	const header = "content-disposition:"
	b.RuleFlag(f.Disposition, b.GuardOffsetBelow(int32(512-len(header)+1), b.LitI(header)))
	f.Filename = b.Flag("hw_body_filename")
	b.RuleFlag(f.Filename, b.LitI("filename="))
	f.RPC = b.Flag("hw_body_rpc_query")
	for _, s := range []string{"\"jsonrpc\"", "\"query\":\"query", "\"query\":\"mutation", "\"query\": \"query", "\"operationname\""} {
		b.RuleFlag(f.RPC, b.LitI(s))
	}
	f.QueryKey = b.Flag("hw_body_query_key")
	b.RuleFlag(f.QueryKey, b.LitI("\"query\""))
	f.ArrayHead = b.Flag("hw_body_array_head")
	b.PrefixFlag(ragel.PrefixSOI, false, f.ArrayHead, "[")
	return f
}
