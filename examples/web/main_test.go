package main

import (
	"io"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestPage(t *testing.T) {
	api := newAPI()
	for path, contentType := range map[string]string{"/": "text/html", "/app.js": "text/javascript", "/shinkai.js": "text/javascript", "/style.css": "text/css"} {
		res, err := api.App().Test(httptest.NewRequest("GET", path, nil))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), contentType) || res.Header.Get("Content-Security-Policy") != csp {
			t.Errorf("%s: %d %v", path, res.StatusCode, res.Header)
		}
		// The CSP would block these: better no such code at all.
		if m := regexp.MustCompile(`(?i)https?://|innerHTML|\sstyle=|\son[a-z]+=|<script>`).Find(b); m != nil {
			t.Errorf("%s holds %q", path, m)
		}
	}
}
