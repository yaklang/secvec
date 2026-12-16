package secvec

import (
	"bytes"

	"github.com/yaklang/minirehs/ragel"
)

// A rename is only meaningful when its source and operation belong
// to one file control. Keep the owner's spelling, including separators.
// "profile" must not introduce a file binding.
func fileControl(key []byte) (owner []byte, action bool) {
	for _, suffix := range [...]string{"old", "original", "source", "action", "operation"} {
		if !httpHasSuffixFold(key, suffix) {
			continue
		}
		n := len(key) - len(suffix)
		end := n
		if end > 0 && (key[end-1] == '-' || key[end-1] == '_') {
			end--
		}
		i := end - len("file")
		if i >= 0 && httpEqualFold(key[i:end], "file") && (i == 0 || key[i] == 'F' || key[i-1] == '_' || key[i-1] == '-') {
			return key[:n], suffix == "action" || suffix == "operation"
		}
	}
	return nil, false
}

type fileTransition struct {
	owner, stem    []byte
	start, end     int
	source, action bool
}

// Consume the existing assignment index. A malformed or repeated role
// invalidates the pair, so never decide until the last field is seen.
func (m *fileTransition) observe(t argumentLayout, sc *ragel.Scratch, tr ragel.TrackKind, raw []byte, eq int) bool {
	key, ok := t.key(eq)
	if !ok {
		return true
	}
	stop := t.mark(eq)
	lo, mid, ok := sc.TrackRawRange(tr, key, stop+1)
	if !ok || mid-lo != stop+1-key {
		return false
	}
	owner, action := fileControl(raw[lo : mid-1])
	if owner == nil {
		return true
	}
	if !t.boundName(sc, tr, raw, key, eq) || action && m.action || !action && m.source {
		return false
	}
	i, from := eq+1, mid
	if action {
		op := t.at(i)
		if op.after != '|' || !httpEqualFold(op.text, "rename") || !httpHasPrefixFold(raw[mid:], "rename") {
			return false
		}
		from += len("rename")
		if tr == ragel.TrackDecoded && httpHasPrefixFold(raw[from:], "%7c") {
			from += 3
		} else if tr == ragel.TrackRaw && from < len(raw) && raw[from] == '|' {
			from++
		} else {
			return false
		}
		i++
	}
	stem, ext := t.at(i), t.at(i+1)
	if len(stem.text) == 0 || stem.after != '.' || ext.after != 0 && ext.after != '&' {
		return false
	}
	end := t.mark(i + 1)
	a, z, ok := sc.TrackRawRange(tr, t.mark(i)-len(stem.text), end)
	if !ok || a != from || z-a != len(stem.text)+1+len(ext.text) ||
		end < len(t.b) && (z >= len(raw) || raw[z] != '&') {
		return false
	}
	name, suffix := raw[a:a+len(stem.text)], raw[a+len(stem.text):z]
	if action {
		if !hasDynamicScriptExt(suffix) {
			return false
		}
		m.action = true
	} else {
		if !httpEqualFold(suffix, ".jpg") && !httpEqualFold(suffix, ".jpeg") && !httpEqualFold(suffix, ".png") &&
			!httpEqualFold(suffix, ".gif") && !httpEqualFold(suffix, ".webp") {
			return false
		}
		m.source = true
	}
	if m.owner == nil {
		m.owner, m.stem, m.start = owner, name, lo
	}
	m.end = z
	return bytes.Equal(owner, m.owner) && bytes.Equal(name, m.stem)
}
