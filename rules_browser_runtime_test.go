package secvec

import "testing"

func TestBrowserRuntimeRoles(t *testing.T) {
	const export = "contextBridge.exposeInMainWorld('preview', "
	const tabs = "browser.tabs.create({active: false, url:"
	const url = "'https://preview.example.invalid/'"
	for v, want := range map[string]string{
		export + "require('node:fs'))":                                         "runtime_capability_export",
		export + "{loader: name => require(name)})":                            "runtime_capability_export",
		"window.process = process; window.require = require;":                  "runtime_capability_export",
		tabs + url + " + document.cookie})":                                    "browser_state_navigation",
		"chrome.tabs.update(42, { 'url': " + url + " + document.cookie });":    "browser_state_navigation",
		"ipcMain.handle('preview',(evt,info)=>child_process.exec(info.label))": "process_invocation",
	} {
		if got := browserScalar([]byte(v)); got != want {
			t.Errorf("got %q want %q for %q", got, want, v)
		}
	}
	for _, v := range []string{
		export + "{get: id => ipcRenderer.invoke('read', id)})",
		export + "{loader: name => require('path')})",
		export + "require('node:path'))",
		export + "{label: 'require'})",
		export + "{slot: eval, slot: format})",
		export + "{get: value => eval(clean(value))})",
		"bridge.exposeInMainWorld('preview',require('fs'))",
		export + "Require('fs'))",
		"window.require = require;", "window.require = bundled;", "window.process = process;",
		"ipcMain.handle('preview',(evt,info)=>child_process.exec(evt.label))",
		"ipcMain.handle('preview',(evt,info)=>child_process.exec(INFO.label))",
		"ipcMain.handle('preview',(evt,info)=>child_process.exec(sanitize(info.label)))",
		tabs + url + ", title: document.cookie})", tabs + url + " + document.title})",
		tabs + url + " + document.cookie, url:'/home'})",
		tabs + url + " + document.cookie, ...opts})",
		tabs + "'/preview/' + document.cookie})",
		"preview.tabs.create({url:" + url + " + document.cookie})",
	} {
		if got := browserScalar([]byte(v)); got != "" {
			t.Errorf("unexpected evidence %q in %q", got, v)
		}
	}
}
