//go:build minirehs_regions

package secvec_tests

// These slots have one corresponding value field with the same envelope.
// A whole query pair, a trimmed value and a body inferred without framing
// are still covered by TestFrozenHTTP and TestFrozenFieldOrigins. They need
// additional context before their vectors can be compared here.
var comparableSlots = map[string][]int{
	"dashboard": {0}, "path": {1, 2}, "separators": {2, 4, 5},
	"peer": {0, 1}, "bad_escape": {0, 1}, "duplicate_length": {0},
	"mixed": {0, 1}, "cookie": {0, 1}, "text": {0}, "chunked": {0},
	"residual": {0, 1, 2, 3}, "report": {1}, "well_known": {0},
	"numeric_fields": {0, 1, 2, 3, 4}, "article": {0},
}
