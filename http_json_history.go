package secvec

import (
	"time"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// A browser can report each completed HTTP operation twice: once in a
// breadcrumb and again as a span. Preserve the exact owner of each URL
// while the ordinary JSON framer is visiting its siblings. No data is
// inherited from the preceding item, a nested object or a different root.
type jsonHistory struct {
	active                bool
	root                  uint8
	envelope, lists, list uint8
	inData                bool
	seen                  uint16
	index                 int
	start, end            uint64
}

const (
	historyCrumb uint8 = 1 << iota
	historySpan
	historyTransaction
)
const (
	historyTime uint16 = 1 << iota
	historyCategory
	historyType
	historyData
	historyURL
	historyMethod
	historyStatus
	historyInvalid
)
const historyComplete = historyTime | historyCategory | historyType | historyData | historyURL | historyMethod | historyStatus

// A record carries UTC on the envelope and Unix seconds on each
// operation. Keep nanoseconds as integers to compare the two endpoints
// even when the JSON numbers have different fractional precision.
func historyUTC(b []byte) bool {
	if len(b) < 20 || len(b) > 30 || b[len(b)-1] != 'Z' || len(b) > 20 && b[19] != '.' {
		return false
	}
	_, err := time.Parse(time.RFC3339Nano, string(b))
	return err == nil
}

func historyTimeNS(b []byte) uint64 {
	if len(b) == 0 || len(b) > 20 || !jsonDigit(b[0]) {
		return 0
	}
	var n uint64
	frac := -1
	for i, c := range b {
		if c == '.' && frac < 0 && i+1 < len(b) {
			frac = 0
			continue
		}
		if !jsonDigit(c) || frac < 0 && i >= 10 || frac >= 9 {
			return 0
		}
		n = n*10 + uint64(c-'0')
		if frac >= 0 {
			frac++
		}
	}
	for i := max(frac, 0); i < 9; i++ {
		n *= 10
	}
	return n
}

func (h *jsonHistory) member(depth int, key []byte, kind byte, v []byte, index int) {
	if depth == 0 {
		h.root++
		if kind != '{' || h.root > 3 {
			h.active = false
		}
		return
	}
	if depth == 1 {
		if h.root == 1 && string(key) == "sent_at" {
			if h.envelope != 0 || kind != '"' || !historyUTC(v) {
				h.active = false
				return
			}
			h.envelope = 1
		} else if h.root == 2 && string(key) == "type" {
			if h.envelope != 1 || kind != '"' || string(v) != "transaction" {
				h.active = false
				return
			}
			h.envelope = 2
		} else if h.root == 3 && h.envelope == 2 {
			switch string(key) {
			case "type":
				if kind != '"' || string(v) != "transaction" || h.lists&historyTransaction != 0 {
					h.active = false
					return
				}
				h.lists |= historyTransaction
				return
			case "breadcrumbs":
				h.list = historyCrumb
			case "spans":
				h.list = historySpan
			default:
				return
			}
			if h.lists&h.list != 0 || kind != '[' {
				h.active = false
				return
			}
			h.lists |= h.list
		}
		return
	}
	if h.list == 0 {
		return
	}
	if depth == 2 {
		h.seen, h.index, h.inData = 0, -1, false
		h.start, h.end = 0, 0
		if kind != '{' {
			h.active = false
		}
		return
	}
	var bit uint16
	var valid bool
	if depth == 3 {
		switch string(key) {
		case "data":
			bit, valid = historyData, kind == '{'
			h.inData = valid
		case "timestamp":
			h.end = historyTimeNS(v)
			bit, valid = historyTime, jsonDigit(kind) && h.end != 0
		case "type":
			if h.list == historyCrumb {
				bit, valid = historyType, kind == '"' && string(v) == "http"
			}
		case "category":
			if h.list == historyCrumb {
				bit, valid = historyCategory, kind == '"' && (string(v) == "xhr" || string(v) == "fetch")
			}
		case "op":
			if h.list == historySpan {
				bit, valid = historyCategory, kind == '"' && string(v) == "http.client"
			}
		case "status":
			if h.list == historySpan {
				bit, valid = historyStatus, kind == '"' && string(v) == "ok"
			}
		case "start_timestamp":
			if h.list == historySpan {
				h.start = historyTimeNS(v)
				bit, valid = historyType, jsonDigit(kind) && h.start != 0
			}
		}
	} else if depth == 4 && h.inData {
		switch string(key) {
		case "url":
			bit, valid = historyURL, kind == '"' && len(v) > 4 && len(v) <= fieldplan.MaxArgumentBytes && v[0] == '/' && v[1] == '/'
			h.index = index
		case "method":
			if h.list == historyCrumb {
				bit, valid = historyMethod, kind == '"' && (string(v) == "GET" || string(v) == "HEAD" || string(v) == "POST")
			}
		case "status_code":
			if h.list == historyCrumb {
				bit, valid = historyStatus, kind == '2' && len(v) == 3 && jsonDigit(v[1]) && jsonDigit(v[2])
			}
		case "type":
			if h.list == historySpan {
				bit, valid = historyMethod, kind == '"' && (string(v) == "xhr" || string(v) == "fetch")
			}
		}
	}
	if bit != 0 {
		if h.seen&bit != 0 || !valid {
			h.seen |= historyInvalid
		}
		h.seen |= bit
	}
}

func (h *jsonHistory) close(depth int, b *httpParamBatch) {
	if depth == 1 && h.root <= 2 && h.root != h.envelope {
		h.active = false
	}
	if h.list == 0 {
		return
	}
	switch depth {
	case 2:
		h.list = 0
	case 3:
		if h.seen == historyComplete && h.start <= h.end && h.index >= 0 && h.index < len(b.slots) {
			m := &b.views.fields[h.index]
			if m.argument == ragel.SyntaxTokens && !m.dotQuote && m.component == httpValueOnly && m.depth == 4 && b.slots[h.index].name == "url" {
				m.historyURL = true
			}
		}
		h.seen, h.index = 0, -1
	case 4:
		h.inData = false
	}
}
