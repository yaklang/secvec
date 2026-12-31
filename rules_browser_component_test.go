package secvec

import (
	"strings"
	"testing"
)

const stateComponent = "function Listing() { const [rows, update] = useState([]);" +
	"fetch('/items').then((r)=>r.json()).then(update);" +
	"return (<main>{rows.map((x)=>(<p dangerouslySetInnerHTML={{__html:x.label}} />))}</main>); }"

const dataView = "<template><span v-html='entry.summary'></span></template>" +
	"<script>export default { async created(){const row = await fetch('/feed').then(r=>r.json());this.entry=row;} };</script>"

func TestComponentBinding(t *testing.T) {
	for _, s := range []string{
		stateComponent,
		strings.ReplaceAll(strings.ReplaceAll(stateComponent, "rows", "names"), "update", "putNames"),
		dataView,
		strings.Replace(dataView, "row = await fetch('/feed').then(r=>r.json())", "[one,row] = await Promise.all([fetch('/first').then(v=>v.json()), fetch('/next').then(v=>v.json())])", 1),
	} {
		if !secVecMarkupRegionPlan.EvalComponentBytes([]byte(s)) {
			t.Errorf("missing bound data %s", s)
		}
	}
	for _, tc := range [][3]string{
		{stateComponent, "update);", "show);"}, {stateComponent, "r.json()", "other.json()"},
		{stateComponent, "rows.map", "other.map"}, {stateComponent, "x.label", "other.label"},
		{stateComponent, "x.label", "sanitize(x.label)"}, {stateComponent, "then(update)", "then(clean).then(update)"},
		{stateComponent, "return", "} function Next() {return"},
		{stateComponent, "return", "update([]);return"}, {stateComponent, "return", "return 'help'; return"},
		{stateComponent, "fetch('/items')", "client.fetch('/items')"},
		{stateComponent, "dangerouslySetInnerHTML", "title"}, {stateComponent, "<p ", "<p title='sample' data-"},
		{stateComponent, "__html", "__text"}, {stateComponent, "fetch('/items')", "'fetch(/items)'"},
		{dataView, "v-html", "v-text"}, {dataView, "v-html", "data-v-html"}, {dataView, "this.entry", "this.key"},
		{dataView, "entry.summary", "sanitize(entry.summary)"}, {dataView, "this.entry=row", "this.entry=sanitize(row)"},
		{dataView, "r=>r.json()", "r=>r.text()"}, {dataView, "</script>", ""}, {dataView, "<script>", "<script type='text/plain'>"},
		{dataView, "this.entry=row", "this.entry=other"},
	} {
		s := strings.Replace(tc[0], tc[1], tc[2], 1)
		if s == tc[0] || secVecMarkupRegionPlan.EvalComponentBytes([]byte(s)) {
			t.Errorf("wrong dependency after %q -> %q", tc[1], tc[2])
		}
	}
}
