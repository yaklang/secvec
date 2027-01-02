package secvec_tests

import (
	"strings"
	"testing"
)

func TestLaunchResourceRoles(t *testing.T) {
	launch := committedLaunch(t, actionInputs(t))
	const site = "https://files.example.invalid/preview"
	doc := "soffice --headless --convert-to pdf --outdir /tmp " + site + ".odt"
	img := "convert -delay 18 " + site + ".mvg preview.png"
	transfer := "curl -sS --config /dev/stdin --output /tmp/preview " + site
	for _, s := range []string{
		doc, "libreoffice --convert-to txt --outdir /var/tmp --headless " + site + ".docx",
		img, "magick " + site + ".msl preview.jpg",
		transfer, strings.Replace(transfer, "--config", "-K", 1),
	} {
		if !launch([]byte(s)) {
			t.Errorf("missing remote operation %q", s)
		}
	}
	for _, s := range []string{
		strings.Replace(doc, site, "notes", 1), strings.Replace(doc, "/tmp", "/home/alex", 1),
		strings.Replace(doc, "--headless", "--help", 1), strings.Replace(doc, "pdf", "--outdir", 1),
		strings.Replace(doc, "--outdir", "--", 1), doc + " other",
		strings.Replace(img, site, "notes", 1), strings.Replace(img, ".mvg", ".jpg", 1),
		strings.Replace(img, "18", "delay", 1), strings.Replace(img, "preview.png", "--", 1),
		strings.Replace(transfer, "--config", "-k", 1), strings.Replace(transfer, "--output", "-O", 1),
		strings.Replace(transfer, "-sS", "--", 1), strings.Replace(transfer, "/dev/stdin", "/etc/config", 1),
		strings.Replace(transfer, "/tmp/preview", "/home/preview", 1), transfer + " --help",
	} {
		if launch([]byte(s)) {
			t.Errorf("accepted incomplete roles %q", s)
		}
	}
}
