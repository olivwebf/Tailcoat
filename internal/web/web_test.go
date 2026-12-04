package web

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestHandler(t *testing.T) {
	apiHit := 0
	h := Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiHit++
		w.WriteHeader(299)
	}))
	get := func(method, path string, hdr ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		for i := 0; i+1 < len(hdr); i += 2 {
			r.Header.Set(hdr[i], hdr[i+1])
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	page := get("GET", "/")
	if page.Code != 200 || !strings.HasPrefix(page.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("/: %d %s", page.Code, page.Header().Get("Content-Type"))
	}
	for _, name := range []string{"app.js", "theme.js", "app.css", "icon.svg", "icon-192.png", "icon-512.png", "badge.png", "manifest.webmanifest"} {
		if w := get("GET", "/static/"+name); w.Code != 200 || w.Header().Get("ETag") == "" {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	if ct := get("GET", "/static/app.js").Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/javascript") {
		t.Errorf("app.js is served as %q", ct)
	}
	if ct := get("GET", "/static/icon-192.png").Header().Get("Content-Type"); ct != "image/png" {
		t.Errorf("an icon is served as %q", ct)
	}
	// The service worker is served from the top, so that it can act for
	// the whole page, and as a script.
	if w := get("GET", "/sw.js"); w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/javascript") ||
		w.Header().Get("Cache-Control") != "no-cache" || w.Header().Get("Content-Security-Policy") != policy {
		t.Errorf("/sw.js: %d %v", w.Code, w.Header())
	}
	etag := get("GET", "/static/app.js").Header().Get("ETag")
	if w := get("GET", "/static/app.js", "If-None-Match", etag); w.Code != http.StatusNotModified || w.Body.Len() != 0 {
		t.Errorf("a current copy: %d", w.Code)
	}

	// Only what is there, by its own name.
	for _, path := range []string{"/index.html", "/static/index.html", "/static/", "/static/../web.go", "/static/x.js",
		"/web.go", "/favicon.ico", "/static/app.js/", "/.git/config", "/static/sw.js", "/sw.js/", "/app.js"} {
		if w := get("GET", path); w.Code != 404 && w.Code != 301 && w.Code != 307 {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	if w := get("POST", "/"); w.Code != 404 {
		t.Errorf("POST /: %d", w.Code)
	}
	if w := get("PUT", "/static/app.js"); w.Code != 404 {
		t.Errorf("PUT a file: %d", w.Code)
	}

	// The API is the API's, whatever the method.
	for _, m := range []string{"GET", "POST"} {
		if w := get(m, "/v1/anything"); w.Code != 299 {
			t.Errorf("%s /v1/: %d", m, w.Code)
		}
	}
	if apiHit != 2 {
		t.Errorf("api reached %d times", apiHit)
	}

	// Every response carries the protections, the API's and errors too.
	for _, path := range []string{"/", "/static/app.js", "/v1/x", "/nope"} {
		w := get("GET", path)
		hd := w.Header()
		if hd.Get("Content-Security-Policy") != policy || hd.Get("X-Frame-Options") != "DENY" ||
			hd.Get("X-Content-Type-Options") != "nosniff" || hd.Get("Referrer-Policy") != "no-referrer" ||
			hd.Get("Cross-Origin-Opener-Policy") != "same-origin" || hd.Get("Cross-Origin-Resource-Policy") != "same-origin" {
			t.Errorf("%s lacks a header: %v", path, hd)
		}
	}
}

func TestPolicy(t *testing.T) {
	for _, want := range []string{"default-src 'none'", "script-src 'self';", "style-src 'self';", "frame-ancestors 'none'", "base-uri 'none'", "form-action 'none'"} {
		if !strings.Contains(policy, want) {
			t.Errorf("policy lacks %q", want)
		}
	}
	for _, bad := range []string{"unsafe-inline", "unsafe-eval", "*", "http:", "https:", "data: ", "blob:"} {
		if strings.Contains(strings.ReplaceAll(policy, "img-src 'self' data:", ""), bad) {
			t.Errorf("policy allows %q", bad)
		}
	}
}

// The page must never turn text from the server into markup or code. These
// are the ways a browser can be made to.
func TestPageHasNoWayToInterpretText(t *testing.T) {
	sinks := regexp.MustCompile(`innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|DOMParser|createContextualFragment|srcdoc|javascript:|setTimeout\(\s*['"\x60]|setInterval\(\s*['"\x60]|\.href\s*=|\.src\s*=|location\s*=|window\.open|postMessage|localStorage`)
	_ = fs.WalkDir(static, "static", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		body, _ := fs.ReadFile(static, p)
		text := string(body)
		if strings.HasSuffix(p, ".js") {
			for i, line := range strings.Split(text, "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "//") {
					continue
				}
				m := sinks.FindString(line)
				// theme.js keeps the chosen look, one of two fixed
				// words, and is the only place anything is kept.
				if m == "localStorage" && p == "static/theme.js" {
					m = sinks.FindString(strings.ReplaceAll(line, "localStorage", ""))
				}
				if m != "" {
					t.Errorf("%s:%d uses %s", p, i+1, m)
				}
			}
		}
		if strings.HasSuffix(p, ".html") {
			// No inline script or style, and nothing from elsewhere.
			if regexp.MustCompile(`<script(?:\s[^>]*)?>\s*[^<\s]`).MatchString(text) || strings.Contains(text, "<style") ||
				strings.Contains(text, " style=") || regexp.MustCompile(` on[a-z]+=`).MatchString(text) {
				t.Errorf("%s has inline script or style", p)
			}
			if strings.Contains(text, "http://") || strings.Contains(text, "https://") || strings.Contains(text, "//") && strings.Contains(text, `src="//`) {
				t.Errorf("%s loads something from elsewhere", p)
			}
		}
		if strings.HasSuffix(p, ".css") && (strings.Contains(text, "url(") || strings.Contains(text, "@import")) {
			t.Errorf("%s loads something", p)
		}
		return nil
	})
}

// PageID changes with the page's files and with nothing else, so it is
// fixed for a build, and differs from a hash of nothing.
func TestPageID(t *testing.T) {
	id := PageID()
	if len(id) != 16 {
		t.Fatalf("PageID = %q, want 16 characters", id)
	}
	if PageID() != id {
		t.Error("PageID is not stable within a build")
	}
	if !regexp.MustCompile(`^[A-Za-z0-9_-]+$`).MatchString(id) {
		t.Errorf("PageID = %q is not URL-safe base64", id)
	}
}

// Dark is written twice in the stylesheet: once for a device that asks for
// it, and once for when it is chosen on the Settings page. The two must not
// drift apart.
func TestTheTwoDarkThemesAreTheSame(t *testing.T) {
	css, err := static.ReadFile("static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	vars := func(open string) []string {
		_, rest, ok := strings.Cut(string(css), open)
		if !ok {
			t.Fatalf("no %q in the stylesheet", open)
		}
		body, _, _ := strings.Cut(rest, "}")
		var out []string
		for _, line := range strings.Split(body, "\n") {
			if line = strings.TrimSpace(line); strings.HasPrefix(line, "--") {
				out = append(out, line)
			}
		}
		return out
	}
	device, chosen := vars(`:root:not([data-theme="light"]) {`), vars(`:root[data-theme="dark"] {`)
	if len(device) < 10 || strings.Join(device, "\n") != strings.Join(chosen, "\n") {
		t.Errorf("the dark themes differ:\n%s\n\n%s", strings.Join(device, "\n"), strings.Join(chosen, "\n"))
	}
}

// The page links to other servers' pages, and to nothing else outside
// itself. The form such a link may take is written twice, here in the page
// and in internal/config for the config file; this holds the page's copy to
// the same cases.
func TestThePageLinksOnlyToOtherTailcoatPages(t *testing.T) {
	js, err := static.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^const OTHER_SERVER = /(.+)/;$`).FindSubmatch(js)
	if m == nil {
		t.Fatal("app.js no longer says what a link to another server looks like")
	}
	link, err := regexp.Compile(strings.ReplaceAll(string(m[1]), `\/`, `/`))
	if err != nil {
		t.Fatal(err)
	}
	for _, good := range []string{"https://nas.example-name.ts.net/", "https://nas.example-name.ts.net:7443/", "https://a.b.ts.net:65535/"} {
		if !link.MatchString(good) {
			t.Errorf("%s is refused", good)
		}
	}
	for _, bad := range []string{
		"https://nas.example-name.ts.net", "http://nas.example-name.ts.net/", "https://example.com/", "https://ts.net/",
		"https://nas.example-name.ts.net.evil.example/", "https://evil.example/nas.example-name.ts.net/",
		"https://nas.example-name.ts.net@evil.example/", "https://evil.example@nas.example-name.ts.net/",
		"https://nas.example-name.ts.net/x", "https://nas.example-name.ts.net/#/actions", "https://nas.example-name.ts.net:0/",
		"https://nas.example-name.ts.net:999999/", "https://NAS.example-name.ts.net/", "javascript:alert(1)",
		"javascript://nas.example-name.ts.net/%0aalert(1)/", "data:text/html,x/", "//nas.example-name.ts.net/", "#/actions",
		"https://nas.example-name.ts.net/\n", " https://nas.example-name.ts.net/",
	} {
		if link.MatchString(bad) {
			t.Errorf("%q would be made a link", bad)
		}
	}
	// h() is the one place an href is set, and it sets rel on these.
	if n := strings.Count(string(js), "setAttribute('href'"); n != 1 {
		t.Errorf("href is set in %d places", n)
	}
	if !strings.Contains(string(js), "el.setAttribute('rel', 'noopener noreferrer')") {
		t.Error("a link to another server no longer withholds where it came from")
	}
}
