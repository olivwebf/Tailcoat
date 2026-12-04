package web

import (
	"testing"

	"github.com/evanw/esbuild/pkg/api"
)

// The page is one script, with two small ones beside it. A syntax error anywhere in it stops all of it,
// and the page then shows nothing but "Loading…". Nothing else in the Go
// tests reads the script, so it is parsed here.
func TestThePagesScriptParses(t *testing.T) {
	for _, name := range []string{"app.js", "theme.js", "sw.js"} {
		src, err := static.ReadFile("static/" + name)
		if err != nil {
			t.Fatal(err)
		}
		res := api.Transform(string(src), api.TransformOptions{Loader: api.LoaderJS, Sourcefile: name, LogLevel: api.LogLevelSilent})
		for _, e := range res.Errors {
			line := 0
			if e.Location != nil {
				line = e.Location.Line
			}
			t.Errorf("%s:%d: %s", name, line, e.Text)
		}
	}
}
