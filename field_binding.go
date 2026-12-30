package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

type bindingRole uint8

const (
	bindingReady bindingRole = 1 << iota
	bindingBean
	bindingPrototype
	bindingJava
	bindingDollar
	bindingFileLead
	bindingType = bindingJava | bindingDollar
)

// httpKeyFacts is independent of the field value. A nonzero binding
// includes a completed "no role" result. Hash is sketch-only.
type httpKeyFacts struct {
	hash         uint64
	binding      bindingRole
	uses         keyUses
	role         HTTPParamRole
	aliasChecked bool
	roles        vecplan.KeyRoles
	business     vecplan.BusinessName
	businessRole HTTPParamRole
}

func (k httpKeyFacts) has(want keyUses) bool { return k.uses&want != 0 }
func (k httpKeyFacts) link() bool            { return k.roles&vecplan.KeyLink != 0 }
func (k httpKeyFacts) file() bool            { return k.roles&vecplan.KeyFile != 0 }
func (k httpKeyFacts) protocol() bool        { return k.roles&vecplan.KeyProtocol != 0 }
func (k httpKeyFacts) markdown() bool        { return k.roles&vecplan.KeyMarkdown != 0 }
func (k httpKeyFacts) callback() bool        { return k.roles&vecplan.KeyCallback != 0 }
func (k httpKeyFacts) allowTLS() bool        { return k.roles&vecplan.KeyAllowTLS != 0 }
func (k httpKeyFacts) directoryFilter() bool { return k.roles&vecplan.KeyDirectoryFilter != 0 }

func committedKey(n int, c ragel.Class, forms, hash uint64) httpKeyFacts {
	role := HTTPParamRole(vecplan.NamedRole(forms))
	return httpKeyFacts{hash: hash, binding: bindingClass(n, c), uses: keyUses(forms),
		roles: vecplan.ProjectKeyRoles(n, forms), role: role,
		business: vecplan.ProjectBusinessName(n, c, forms), businessRole: role}
}

func independentKey(name string) httpKeyFacts {
	f := vecplan.NameSpelling().ReadString(name)
	return committedKey(len(name), f.Classes, f.Forms, f.Hash)
}

var staticReqHeaderBinding = func() []httpKeyFacts {
	rp := plans.RequestHeaderPlan()
	out := make([]httpKeyFacts, 1)
	for id := uint16(1); ; id++ {
		name := rp.Name(id)
		if name == "" {
			break
		}
		out = append(out, independentKey(name))
	}
	return out
}()

func (m *httpFieldMeta) admitKey(name string) {
	if m.keyFacts.binding != 0 {
		return
	}
	if id := int(m.reqHeaderID); id != 0 && id < len(staticReqHeaderBinding) {
		m.keyFacts = staticReqHeaderBinding[id]
		return
	}
	m.keyFacts = independentKey(name)
}

func (k bindingRole) affectsValue() bool { return k&(bindingType|bindingPrototype) != 0 }

// Below nine bytes only the four-byte file lead and the case-sensitive
// type/class endings can affect the binding. Name forms are independent.
func shortBinding(key string) (bindingRole, bool) {
	n := len(key)
	if n >= 9 {
		return 0, false
	}
	if n == 4 && key[0]|32 == 'f' {
		return bindingReady | bindingFileLead, true
	}
	if n >= 5 && (key[n-2:] == "pe" || key[n-2:] == "ss") {
		return 0, false
	}
	return bindingReady, true
}

func bindingOf(key string) bindingRole {
	if role, ok := shortBinding(key); ok {
		return role
	}
	_, c := fieldplan.BindingKeys().WordClasses(key)
	return bindingClass(len(key), c)
}

func bindingClass(n int, c ragel.Class) bindingRole {
	v := bindingReady
	if n == 4 && c&fieldplan.KeyFileLead != 0 {
		v |= bindingFileLead
	}
	if c&fieldplan.KeyJava != 0 {
		v |= bindingJava
	}
	if c&fieldplan.KeyDollar != 0 {
		v |= bindingDollar
	}
	switch {
	case n >= 14 && c&fieldplan.KeyBracket != 0 || c&(fieldplan.KeyClass|fieldplan.KeyLeadingDot) == fieldplan.KeyClass:
		v |= bindingBean | bindingPrototype
	case c&fieldplan.KeyUnderscore != 0:
		if n == 9 || c&fieldplan.KeySeparator != 0 {
			v |= bindingPrototype
		}
	case n >= len("constructorprototype") && c&(fieldplan.KeyCtor|fieldplan.KeyProto) == fieldplan.KeyCtor|fieldplan.KeyProto:
		v |= bindingPrototype
	}
	return v
}

func (m *httpFieldMeta) binding(name string) bindingRole {
	if m.nameBinding == 0 {
		m.admitKey(name)
		m.nameBinding, m.nameUses = m.keyFacts.binding, m.keyFacts.uses
	}
	return m.nameBinding
}

func (m *httpFieldMeta) hasNameUse(name string, want keyUses) bool {
	if m.nameBinding == 0 {
		m.binding(name)
	}
	return m.nameUses&want != 0
}
