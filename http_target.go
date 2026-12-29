//go:build minirehs_regions

package secvec

import (
	"strings"
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
)

const (
	privDirGit = iota
	privDirSVN
	privDirWebInf
)

var httpPrivateDirSuffixPlan = func() *ragel.BytePatternPlan {
	p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
		Patterns: []ragel.BytePattern{
			{ID: privDirGit, Text: "/.git/"},
			{ID: privDirSVN, Text: "/.svn/"},
			{ID: privDirWebInf, Text: "/web-inf/"},
		},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

// Inspect the end of the final path component. The preceding directory
// is significant for repository and container metadata. Long basenames
// still expose their extension, but a clipped name cannot match a whole
// basename. The decoder supplies an existing lane, never a second scan.
const httpPrivateTailBytes = 32

func httpPrivateTarget(path string, leaf int) bool {
	if len(path) < 3 {
		return false
	}
	tail := path[max(0, len(path)-httpPrivateTailBytes):]
	if strings.IndexByte(tail, '.') < 0 && leaf != len("id_rsa") && leaf != len("id_ed25519") {
		return false
	}
	var lower [httpPrivateTailBytes]byte
	for i := 0; i < len(tail); i++ {
		lower[i] = asciiLowerLUT[tail[i]]
	}
	s := unsafe.String(unsafe.SliceData(lower[:len(tail)]), len(tail))
	start := max(0, len(s)-leaf)
	// A decoded separator can introduce another component in this lane.
	if i := strings.LastIndexAny(s[start:], "/\\"); i >= 0 {
		start += i + 1
	}
	name := s[start:]
	if start != 0 || leaf <= len(s) {
		switch name {
		case ".env", ".env.local", ".env.production", ".git-credentials", ".htpasswd", ".htaccess",
			"web.config", "id_rsa", "id_ed25519", ".npmrc", ".netrc":
			return true
		case "config", "head", "index", "packed-refs":
			return httpPrivateDirSuffixPlan.MatchSuffixString(s[:start])&(1<<privDirGit) != 0
		case "entries", "wc.db":
			return httpPrivateDirSuffixPlan.MatchSuffixString(s[:start])&(1<<privDirSVN) != 0
		case "web.xml":
			return httpPrivateDirSuffixPlan.MatchSuffixString(s[:start])&(1<<privDirWebInf) != 0
		}
	}
	// Backup, editor swap, include and private configuration files.
	if len(name) > 0 && name[len(name)-1] == '~' {
		return webFileStem(name[:len(name)-1])
	}
	i := strings.LastIndexByte(name, '.')
	if i < 0 {
		return false
	}
	switch name[i:] {
	case ".bak", ".backup", ".bkp", ".old", ".save", ".swp", ".swo", ".inc", ".cnf":
		return true
	case ".java":
		// Source downloads are common. A source suffix appended to
		// an existing web resource is a different operation.
		return webFileStem(name[:i])
	}
	return false
}

func webFileStem(s string) bool {
	i := strings.LastIndexByte(s, '.')
	if i < 0 {
		return false
	}
	switch s[i:] {
	case ".php", ".php3", ".php5", ".jsp", ".jspx", ".asp", ".aspx", ".cgi", ".pl", ".py", ".rb",
		".cfm", ".config", ".env", ".conf", ".ini", ".html", ".htm", ".css", ".js", ".xml", ".json",
		".gif", ".png", ".jpg", ".jpeg", ".svg":
		return true
	}
	return false
}
