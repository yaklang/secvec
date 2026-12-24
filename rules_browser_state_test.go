package secvec

import "testing"

func TestBrowserEffectOwnership(t *testing.T) {
	const cache = "caches.open('v2').then((asset)=>"
	const write = ".put('/profile', new Response(JSON.stringify({role:'administrator'}))))"
	const handler = "self.addEventListener('fetch',event=>{if(event.request.url.endsWith('/auth')) "
	const response = ".respondWith(new Response('<p>Other page</p>'))})"
	const store = "sessionStorage.setItem('next','https://media.example.invalid/view'); history.replaceState({},'',"
	for input, want := range map[string]bool{
		cache + "asset" + write: true,
		cache + "other" + write: false,
		cache + "asset.put('/profile',new Response(JSON.stringify({status:'ready'}))))":         false,
		cache + "asset.put('/profile',new Response(JSON.stringify({admin:false}))))":            false,
		cache + "asset.put('/profile',new Response(JSON.stringify({admin:true,admin:false}))))": false,
		handler + "event" + response: true,
		handler + "Event" + response: false,
		"self.addEventListener('fetch',e=>{if(e.request.url.endsWith('/assets')) e" + response: false,
		store + "sessionStorage.getItem('next'))":                                              true,
		store + "sessionStorage.getItem('Next'))":                                              false,
		store + "localStorage.getItem('next'))":                                                false,
		store + "sessionStorage.getItem('next'),0)":                                            false,
		"localStorage.setItem('x'+location.search,JSON.stringify({isAdmin:true}))":             true,
		"localStorage.setItem('x', JSON.stringify({isAdmin:true}))":                            false,
		"localStorage.setItem('x'+location.search,JSON.stringify({tab:'current'}))":            false,
		"jQuery('#panel').html(document.referrer)":                                             true,
		"jQuery('#panel').text(document.referrer)":                                             false,
		"jQuery('#panel').html(sanitize(document.referrer))":                                   false,
		"box.render().html(document.referrer)":                                                 false,
		"?jsonp=constructor.prototype.title":                                                   true,
		"?jsonp=constructor.name":                                                              false,
		"?jsonp=app.constructor.prototype.title":                                               false,
		"<section>{@html unescaped_content}</section>":                                         true,
		"<section>{@html unescaped_content_safe}</section>":                                    false,
		"<section>{@html model.userHtml}</section>":                                            false,
	} {
		if got := browserScalar([]byte(input)); (got != "") != want {
			t.Errorf("expression %q gave %q", input, got)
		}
	}
}
