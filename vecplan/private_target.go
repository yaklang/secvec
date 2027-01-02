package vecplan

// PrivateTargetSuffixes declares folded terminal literals. Raw paths also
// admit backslash-separated basenames. Key names after a backslash require
// additional evidence and are declared separately.
func PrivateTargetSuffixes(raw bool) []string {
	var terms []string
	add := func(t ...string) { terms = append(terms, t...) }
	add(
		"/.env", "/.env.local", "/.env.production", "/.git-credentials", "/.htpasswd", "/.htaccess",
		"/web.config", "/id_rsa", "/id_ed25519", "/.npmrc", "/.netrc",
	)
	if raw {
		add(`\.env`, `\.env.local`, `\.env.production`, `\.git-credentials`, `\.htpasswd`, `\.htaccess`, `\web.config`, `\.npmrc`, `\.netrc`)
	}
	add("/.git/config", "/.git/head", "/.git/index", "/.git/packed-refs",
		"/.svn/entries", "/.svn/wc.db", "/web-inf/web.xml",
		".bak", ".backup", ".bkp", ".old", ".save", ".swp", ".swo", ".inc", ".cnf",
	)
	webExts := []string{
		".php", ".php3", ".php5", ".jsp", ".jspx", ".asp", ".aspx", ".cgi", ".pl", ".py", ".rb",
		".cfm", ".config", ".env", ".conf", ".ini", ".html", ".htm", ".css", ".js", ".xml", ".json",
		".gif", ".png", ".jpg", ".jpeg", ".svg",
	}
	for _, ext := range webExts {
		add(ext+"~", ext+".java")
	}

	return terms
}

func BackslashKeySuffixes() [2]string { return [2]string{`\id_rsa`, `\id_ed25519`} }

// BackslashKeyTarget preserves the original 32-byte dot window and leaf
// length gate. A dot outside that window cannot qualify a key.
func BackslashKeyTarget(leaf, size, dotEnd int) bool {
	return leaf == len("id_rsa") || leaf == len("id_ed25519") || dotEnd > 0 && size-dotEnd < 32
}
