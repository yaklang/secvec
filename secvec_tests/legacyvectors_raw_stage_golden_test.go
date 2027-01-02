package secvec_tests

// Measured with 94ab1ff / 1436989. Each spelling was scanned separately.
// Raw EOF flags + byteStatistics.projectByteStats feed the first stage of
// vectorFrame.coordinates, before projectNormalizedText, operators or policy.
// d16/17 and d21/22 use that spelling's own canonicalView counters. For d20
// use the raw-track comment flags before document discounts. In particular,
// an observation made only on a decoded track cannot change the raw d20.
// Unlisted values equal the original vector after its older raw corrections.
var payloadMorphology = map[string]map[int]float32{
	"uuid_v4":                  {0: 0.1875},
	"binary_invalid_utf8":      {1: 0.058333334},
	"numeric":                  {1: 0.105},
	"unequal":                  {1: 0.0875},
	"scanner":                  {1: 0.2275},
	"config":                   {1: 0.2828767, 4: 0, 6: 0.70958906, 21: 1},
	"display":                  {1: 0.18958333},
	"member":                   {1: 0.33333334, 17: 0},
	"xss_script_tag":           {1: 0.27820513},
	"cmdi_short_shell_tail_id": {1: 0.30333334},
	"cmdi_powershell":          {1: 0.27142859},
	"path_trav_encoded":        {1: 0.16851851},
	"redir_bare_proto_rel":     {1: 0.28},
	"ssrf_hex_loopback":        {1: 0.175},
	"jndi_obfuscated":          {1: 0.23947369},
	"ssti_jinja_globals":       {1: 0.18846154},
	"xxe_external_entity":      {1: 0.20056179},
	"deser_java_b64":           {1: 0.28},
	"nosql_ne_bypass":          {1: 0.17872341, 4: 0.95},
	"webshell_php_eval":        {1: 0.16333333},
	"crlf_encoded_cookie":      {1: 0.20222223, 20: 0, 21: 0},
	"prompt_injection":         {1: 0.3047059},
	"enc_double_url_sqli":      {1: 0.13910256, 20: 0},
	"enc_html_uni_xss":         {1: 0.165},
	"enc_b64_sqli_blob":        {1: 0.30454546},
	"regex_url_encoded":        {0: 0.09615385, 1: 0.09423077, 4: 0, 17: 0.45, 22: 0},
	"jwt_alg_none_tamper":      {1: 0.28},
}

// Do not mutate shared maps. In particular, two equal Cookie values share
// old frozen data but still have independent field identities.
func extendRaw(existing, additions map[int]float32) map[int]float32 {
	if len(additions) == 0 {
		return existing
	}
	merged := make(map[int]float32, len(existing)+len(additions))
	for i, x := range existing {
		merged[i] = x
	}
	for i, x := range additions {
		if _, ok := existing[i]; ok || !(i >= 0 && i < 8 || i == 16 || i == 17 || i >= 20 && i < 24) {
			panic("raw morphology overlaps a frozen coordinate")
		}
		merged[i] = x
	}
	return merged
}

func init() {
	for name, x := range payloadMorphology {
		beforePolicy[name] = extendRaw(beforePolicy[name], x)
	}
}
