package secvec

// programClass assigns stable roles to exact grammar literals.
func programClass(name string) string {
	switch name {
	case "sh", "ash", "bash", "dash", "ksh", "zsh", "mksh", "csh", "tcsh", "fish", "su":
		return "shell"
	case "python", "python2", "python3":
		return "python"
	case "perl", "perl5":
		return "perl"
	case "php":
		return "php"
	case "ruby":
		return "ruby"
	case "node", "nodejs":
		return "node"
	case "lua", "luajit":
		return "lua"
	case "Rscript", "rscript":
		return "r"
	case "curl", "wget":
		return "transfer"
	case "dig", "nslookup", "host", "ping", "ping6", "getent":
		return "network"
	}
	return ""
}
