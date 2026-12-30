package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

type bindingRole vecplan.Binding

const (
	bindingReady     = bindingRole(vecplan.BindingReady)
	bindingBean      = bindingRole(vecplan.BindingBean)
	bindingPrototype = bindingRole(vecplan.BindingPrototype)
	bindingJava      = bindingRole(vecplan.BindingJava)
	bindingDollar    = bindingRole(vecplan.BindingDollar)
	bindingFileLead  = bindingRole(vecplan.BindingFileLead)
	bindingType      = bindingRole(vecplan.BindingType)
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

func bindingOf(key string) bindingRole { return bindingRole(vecplan.FieldBinding(key)) }
func bindingClass(n int, c ragel.Class) bindingRole {
	return bindingRole(vecplan.ProjectName(n, c, 0).Binding)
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
