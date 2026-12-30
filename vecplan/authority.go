package vecplan

import "github.com/yaklang/minirehs/ragel"

// Authority keys identify settings for which two scalar values can carry
// independent authority. The container chooses the identity comparison.
const (
	AuthorityMethod ragel.Class = 1 << iota
	AuthorityRole
	AuthorityLevel
	AuthorityFlag
	AuthorityAccess
	AuthorityAction
	AuthorityStatus
	AuthorityCommand
	AuthorityPrice
	AuthorityAmount
)

// Values may have several meanings. A match only describes a value in
// the relevant key's context. IDs are local to the value plan.
const (
	AuthorityVerb ragel.Class = 1 << iota
	AuthorityHighRole
	AuthorityLowRole
	AuthorityTrue
	AuthorityFalse
	AuthorityHighAccess
	AuthorityLowAccess
	AuthorityDestructive
	AuthorityReadOnly
	AuthorityApproved
	AuthorityPending
	AuthorityActive
	AuthorityTerminated
	AuthorityShell
)

func authorityPlan(spec ragel.AtomSpec, declare func(func(ragel.Class, ...string))) *ragel.AtomPlan {
	declare(func(class ragel.Class, words ...string) {
		for _, word := range words {
			spec.Terms = append(spec.Terms, ragel.AtomTerm{Text: word, Class: class})
		}
	})
	p, err := ragel.CompileAtomPlan(spec)
	if err != nil {
		panic(err)
	}
	return p
}

var authorityKeys = authorityPlan(ragel.AtomSpec{
	Terms: []ragel.AtomTerm{{Text: "_method", Class: AuthorityMethod, ExactCase: true}},
}, func(add func(ragel.Class, ...string)) {
	add(AuthorityRole, "role", "roles", "user_role", "account_role", "scope", "permission", "permissions", "privilege", "privileges", "group", "type")
	add(AuthorityLevel, "access_level", "level", "tier")
	add(AuthorityFlag, "admin", "is_admin", "isadmin", "superuser", "debug", "debug_mode", "auth", "authorized")
	add(AuthorityAccess, "access", "visibility")
	add(AuthorityAction, "action", "op", "operation")
	add(AuthorityStatus, "status", "approved", "verified", "authenticated")
	add(AuthorityCommand, "cmd", "command", "exec")
	add(AuthorityPrice, "price", "unit_price", "total", "cost")
	add(AuthorityAmount, "amount")
})

var authorityValues = authorityPlan(ragel.AtomSpec{DecimalBytes: 20, ExcludeInitial: "'\""}, func(add func(ragel.Class, ...string)) {
	add(AuthorityVerb, "put", "patch", "delete", "get", "post", "head", "options", "connect", "trace")
	add(AuthorityHighRole, "admin", "administrator", "root", "superuser", "system", "owner")
	add(AuthorityLowRole, "user", "guest", "member", "reader", "viewer", "read", "editor", "staff", "anon", "anonymous", "normal")
	add(AuthorityTrue, "1", "true")
	add(AuthorityFalse, "0", "false")
	add(AuthorityHighAccess, "private", "internal", "admin", "restricted")
	add(AuthorityLowAccess, "public", "open", "guest", "anonymous")
	add(AuthorityDestructive, "delete", "drop", "destroy", "purge", "grant", "admin", "exec")
	add(AuthorityReadOnly, "view", "read", "list", "get", "show", "search")
	add(AuthorityApproved, "approved", "yes", "true", "1", "verified", "admin")
	add(AuthorityPending, "pending", "no", "false", "0", "unverified", "rejected", "guest")
	add(AuthorityActive, "active", "enabled")
	add(AuthorityTerminated, "deleted", "disabled", "revoked", "banned")
	add(AuthorityShell, "id", "whoami", "ls", "pwd", "uname", "cat", "env", "sh", "bash", "status")
})

func AuthorityKeys() *ragel.AtomPlan   { return authorityKeys }
func AuthorityValues() *ragel.AtomPlan { return authorityValues }
