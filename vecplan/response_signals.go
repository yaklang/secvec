package vecplan

import (
	"github.com/yaklang/minirehs/ragel"
)

// RegisterResponseSignals declares independent response witnesses in
// fixed order: diagnostic, configuration, listing and command output.
// The response prefix is shared by the shape reader and these actions.
func RegisterResponseSignals(b *ragel.Builder) (slots [4]ragel.SlotID) {
	slots[0] = b.Slot("resp_stack_sql")
	slots[1] = b.Slot("resp_secret")
	slots[2] = b.Slot("resp_dir_list")
	slots[3] = b.Slot("resp_cmd_echo")
	b.RuleCount(slots[0], 1, b.Re(`(?i)(?:sql syntax|mysql_fetch|ora-[0-9]{4,5}|postgresql query failed|sqlstate\[|sqlite3::|unclosed quotation mark|syntax error at or near|traceback \(most recent call last\)|exception in thread|at java\.|at org\.springframework|referenceerror:|typeerror:|syntaxerror:|fatal error:|stack trace:|panic: runtime error)`, 0))
	b.RuleCount(slots[1], 1, b.Re(`(?i)(?:-----begin (?:rsa |ec |openssh )?private key|akia[0-9a-z]{8,}|aws_secret_access_key|aws_access_key_id|db_password\s*=|database_url\s*=|redis_password|api_secret|jwt_secret|"private_key"\s*:)`, 0))
	b.RuleCount(slots[2], 1, b.Re(`(?i)(?:index of /|<title>\s*index of|parent directory</a>|directory listing for /)`, 0))
	b.RuleCount(slots[3], 1, b.Re(`(?i)(?:uid=[0-9]+|gid=[0-9]+|groups=[0-9]+|root:x:0:0:|daemon:x:|/bin/bash|/sbin/nologin|windows ip configuration|volume serial number|directory of c:\\)`, 0))
	return
}
