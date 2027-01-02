package plans

// MethodClass groups the canonical method label from StartLine. It never
// borrows the request line. Unknown methods remain distinct from reads.
type MethodClass uint8

const (
	MethodUnknown MethodClass = iota
	MethodRead
	MethodPost
	MethodPut
	MethodPatch
	MethodDelete
)

func ClassifyMethod(label string) MethodClass {
	switch label {
	case "GET", "HEAD", "OPTIONS":
		return MethodRead
	case "POST":
		return MethodPost
	case "PUT":
		return MethodPut
	case "PATCH":
		return MethodPatch
	case "DELETE":
		return MethodDelete
	default:
		return MethodUnknown
	}
}
