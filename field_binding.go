package secvec

import (
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

type bindingRole vecplan.Binding

const bindingType = bindingRole(vecplan.BindingType)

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

func lookupStaticReqHeaderID(name string) uint16 {
	if name == "" {
		return 0
	}
	return plans.RequestHeaderPlan().Identify(unsafe.Slice(unsafe.StringData(name), len(name))).ID
}

var (
	uriPathKeyFacts = independentKey("_uri_path")
	bodyKeyFacts    = independentKey("_body")
)

func (m *httpFieldMeta) admitKey(name string) {
	if m.keyFacts.binding != 0 {
		return
	}
	m.coldDirty = true
	if id := int(m.reqHeaderID); id != 0 && id < len(staticReqHeaderBinding) {
		m.keyFacts = staticReqHeaderBinding[id]
		return
	}
	if name == "_uri_path" {
		m.keyFacts = uriPathKeyFacts
		return
	}
	if name == "_body" {
		m.keyFacts = bodyKeyFacts
		return
	}
	m.keyFacts = independentKey(name)
}

func bindingClass(n int, c ragel.Class) bindingRole {
	return bindingRole(vecplan.ProjectName(n, c, 0).Binding)
}

func (m *httpFieldMeta) binding(name string) bindingRole {
	if m.nameBinding == 0 {
		m.admitKey(name)
		m.nameBinding, m.nameUses = m.keyFacts.binding, m.keyFacts.uses
		m.coldDirty = true
	}
	return m.nameBinding
}
