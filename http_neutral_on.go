//go:build minirehs_regions && secvec_value_cache

package secvec

// Enable a request-local cache of verified neutral projections for
// requests with at least 48 fields. Pages are allocated on demand,
// up to 512 prefixes per worker. No entry survives the request.
// secvec_repeat_values takes precedence when both tags are present.
const reuseNeutralValues = !reuseHTTPValues
