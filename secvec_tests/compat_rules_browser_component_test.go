package secvec_tests

const stateComponent = "function Listing() { const [rows, update] = useState([]);" +
	"fetch('/items').then((r)=>r.json()).then(update);" +
	"return (<main>{rows.map((x)=>(<p dangerouslySetInnerHTML={{__html:x.label}} />))}</main>); }"

const dataView = "<template><span v-html='entry.summary'></span></template>" +
	"<script>export default { async created(){const row = await fetch('/feed').then(r=>r.json());this.entry=row;} };</script>"
