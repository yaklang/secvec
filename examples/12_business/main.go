//go:build minirehs_regions

// Command 12_business fits a small caller-defined workload classifier
// offline, then shares the frozen model with a shadow worker.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"

	sv "github.com/yaklang/secvec"
)

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func request(body string) []byte {
	return []byte(fmt.Sprintf("POST /api HTTP/1.1\r\nHost: shop.invalid\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body))
}

func main() {
	dir := flag.String("demo-dir", "", "create a directory with portable and bound models, aliases and five synthetic frames")
	content := flag.Bool("content", false, "fit cross-transport centers using field roles and value shapes")
	flag.Parse()
	d, err := sv.DefaultHTTPDetector()
	must(err)
	cfg, err := sv.DefaultHTTPScreenConfig()
	must(err)
	var base *sv.HTTPProfile
	aliases := []sv.HTTPBusinessAlias{
		{Location: sv.LocBody, Name: "articleRef", As: "sku"},
		{Location: sv.LocBody, Name: "copies", As: "quantity"},
	}
	profile, err := base.WithBusinessAliases(aliases...)
	must(err)
	plan, err := sv.NewHTTPPlan(sv.HTTPWorkerConfig{
		Version: 1, Detector: d, Multi: cfg, Profile: profile, Representation: sv.HTTPWire1,
		MaxRequestBytes: 1 << 20, RecycleBytes: 256 << 10, RecycleFields: 256,
	})
	must(err)
	var worker sv.HTTPWorker
	defer worker.Close()
	ctx := context.Background()
	opts := sv.HTTPShadowOptions{Input: sv.HTTPInputComplete}

	// Synthetic examples from three imaginary contracts per workload.
	// Keep derivatives of a template together in real training and testing.
	var examples []sv.HTTPBusinessExample
	type example struct{ label, group, body string }
	samples := []example{
		{"catalog", "books", `{"q":"birds","page":1}`},
		{"catalog", "music", `{"search":"jazz","limit":5}`},
		{"catalog", "films", `{"keyword":"drama","offset":3}`},
		{"orders", "parts", `{"sku":"wheel","qty":2}`},
		{"orders", "plants", `{"product_id":73,"quantity":1}`},
		{"orders", "paper", `{"item_id":"card","units":10}`},
	}
	if *content {
		// The two workloads use the same keys. What matters is who
		// supplies the document and who supplies the plain text.
		samples = append(samples,
			example{"render", "news", `{"messages":[{"role":"user","content":"Format the news"},{"role":"assistant","content":"<p>News</p>"}]}`},
			example{"render", "calendar", `{"messages":[{"role":"user","content":"Make a calendar"},{"role":"assistant","content":"<b>Friday</b>"}]}`},
			example{"render", "index", `{"messages":[{"role":"user","content":"List the items"},{"role":"assistant","content":"<li>List</li>"}]}`},
			example{"summarize", "trips", `{"messages":[{"role":"user","content":"<p>Tours</p>"},{"role":"assistant","content":"Visit the park"}]}`},
			example{"summarize", "sports", `{"messages":[{"role":"user","content":"<b>Match</b>"},{"role":"assistant","content":"Even score"}]}`},
			example{"summarize", "museum", `{"messages":[{"role":"user","content":"<li>Art</li>"},{"role":"assistant","content":"New exhibition"}]}`},
		)
	}
	for _, x := range samples {
		_, obs, err := worker.InspectBusiness(ctx, plan, request(x.body), opts)
		must(err)
		examples = append(examples, sv.HTTPBusinessExample{Label: x.label, Group: x.group, Observation: obs})
	}
	train := sv.FitHTTPBusiness
	if *content {
		train = sv.FitHTTPBusinessContent
	}
	fit, err := train(examples, sv.HTTPBusinessOptions{})
	must(err)
	// Select the service profile from trusted configuration. Binding
	// detects a missing or swapped alias file when deploying this copy.
	bound, err := fit.BindVocabulary(profile)
	must(err)
	frozen, err := bound.MarshalBinary()
	must(err)
	// Verify provenance before loading an artifact from another process.
	model, err := sv.ParseHTTPBusinessModel(frozen)
	must(err)
	fmt.Println("centers", model.CenterCount())
	if *dir != "" {
		portable, err := fit.MarshalBinary()
		must(err)
		names, err := json.Marshal(aliases)
		must(err)
		writeDemo(*dir, portable, frozen, names)
		for i := 1; i <= model.CenterCount(); i++ {
			center, _ := model.Center(i)
			fmt.Printf("center=%d label=%q support=%d cohesion=%.3f\n", i, center.Label, center.Support, center.Cohesion)
		}
	}
	bodies := []string{
		`{"term":"history","page_size":5}`,
		`{"articleRef":"journal","copies":2}`,
		`[{"articleRef":"journal"},{"copies":2}]`,
	}
	if *content {
		bodies = append(bodies,
			`{"messages":[{"role":"user","content":[{"type":"input_text","text":"Weekly note"}]},{"role":"assistant","content":[{"type":"output_text","text":"<p>Plans</p>"}]}]}`,
			`{"messages":[{"role":"user","content":"<p>Plans</p>"},{"role":"assistant","content":"Weekly note"}]}`,
			`{"messages":[{"role":"user"},{"content":"Weekly note"},{"role":"assistant","content":"<p>Plans</p>"}]}`,
		)
	}
	for _, body := range bodies {
		result, obs, err := worker.InspectBusiness(ctx, plan, request(body), opts)
		must(err)
		match := model.Classify(&obs)
		// The security decision remains independent of the business label.
		fmt.Printf("alert=%t review=%t action=%v class=%q status=%v groups=%d\n",
			result.Alert, result.Review, result.Advice.Action, match.Label, match.Status, match.Support)
	}
}

// The fourth request has conflicting media declarations. Only the
// fifth needs the service-specific vocabulary.
func writeDemo(dir string, portable, bound, names []byte) {
	var frames []byte
	for i, wire := range [][]byte{
		request(`{"term":"history","page_size":5}`),
		request(`{"sku":"journal","quantity":2}`),
		request(`[{"sku":"journal"},{"quantity":2}]`),
		bytes.Replace(request(`{"q":"books","page":2}`), []byte("application/json"), []byte("application/x-www-form-urlencoded"), 1),
		request(`{"articleRef":"journal","copies":2}`),
	} {
		frames = binary.BigEndian.AppendUint32(frames, uint32(i+1))
		frames = append(frames, 0) // unused by the timing tool
		frames = binary.BigEndian.AppendUint32(frames, uint32(len(wire)))
		frames = append(frames, wire...)
	}
	must(os.Mkdir(dir, 0700))
	must(os.WriteFile(filepath.Join(dir, "model.bin"), portable, 0600))
	must(os.WriteFile(filepath.Join(dir, "bound.bin"), bound, 0600))
	must(os.WriteFile(filepath.Join(dir, "aliases.json"), names, 0600))
	must(os.WriteFile(filepath.Join(dir, "frames.bin"), frames, 0600))
}
