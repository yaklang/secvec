package fieldplan

// Shared lexical shapes. A complete form alone carries no action.
const (
	FilePattern       = `/[a-zA-Z0-9_/.-]*`
	StagedFilePattern = `/(?:tmp|var/tmp|dev/shm)/[a-zA-Z0-9_/.-]*[a-zA-Z0-9_.-]`
	SimpleOperation   = ProgramPrefix + SimpleUnqualified
	SimpleUnqualified = `(?:id|whoami|hostname|pwd|groups|env|uname(?:[ \t]+-[a-zA-Z])?|printenv(?:[ \t]+[a-zA-Z][a-zA-Z0-9_]*)?|ls(?:[ \t]+-[a-zA-Z]+)?(?:[ \t]+` + FilePattern + `)?)`
)

const (
	OptionSwitch  = "(?:--(?:login|norc|noprofile|restricted|posix)|-[seilxurfampv]{1,11})"
	OptionValue   = "[-+][oO]"
	OptionBody    = "-[seilxurfampv]{0,10}c"
	OptionSetting = "extglob|globstar|nullglob|errexit|noglob|nounset|pipefail|posix|xtrace"
	SimpleHead    = ProgramPrefix + "(?:id|whoami|hostname|pwd|groups|env|uname|printenv|ls)"
)
