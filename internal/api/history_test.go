package api

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/history"
)

// recordedStore holds two minutes of readings ending now, with a gap.
func recordedStore() *history.Store {
	s := history.NewStore()
	now := time.Now()
	for i := 8; i >= 0; i-- {
		if i == 4 {
			continue // one step with nothing recorded
		}
		s.Record(now.Add(-time.Duration(i)*15*time.Second), []history.Sample{
			{Key: history.Key{Metric: history.MetricCPU}, Value: float64(10 * i)},
			{Key: history.Key{Metric: history.MetricDisk, Label: "/srv/data"}, Value: 5e11},
		})
	}
	return s
}

func TestHistory(t *testing.T) {
	src := Sources{System: goodSystem(), History: recordedStore()}

	rec := do(t, NewHandler(src, quietLogger()), "GET", "/v1/info")
	var info Info
	json.Unmarshal(rec.Body.Bytes(), &info)
	if !reflect.DeepEqual(info.Capabilities, []string{"system", "history"}) {
		t.Errorf("capabilities = %v", info.Capabilities)
	}

	for _, r := range history.Ranges {
		rec := do(t, NewHandler(src, quietLogger()), "GET", "/v1/history?range="+r.Name)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d: %s", r.Name, rec.Code, rec.Body)
		}
		var got HistoryResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("%s: %v", r.Name, err)
		}
		if got.Range != r.Name || got.Points != r.Points || got.StepSeconds != int64(r.Step/time.Second) {
			t.Errorf("%s: header = %+v", r.Name, got)
		}
		if len(got.Series) != 2 || got.Series[0].Metric != "cpu.usage_percent" || got.Series[1].Metric != "disk.used_bytes" || got.Series[1].Label != "/srv/data" {
			t.Fatalf("%s: series = %+v", r.Name, got.Series)
		}
		for _, s := range got.Series {
			if len(s.Avg) != r.Points || len(s.Max) != r.Points {
				t.Errorf("%s %s: %d and %d values, want %d", r.Name, s.Metric, len(s.Avg), len(s.Max), r.Points)
			}
		}
		// The range ends now: its last step holds the present moment.
		end := got.Start.Add(time.Duration(got.Points) * r.Step)
		if now := time.Now(); now.Before(end.Add(-r.Step)) || now.After(end.Add(time.Second)) {
			t.Errorf("%s: covers %v to %v, and it is %v", r.Name, got.Start, end, now)
		}
	}

	// Field names, units in the names, and null for a step with no data.
	body := do(t, NewHandler(src, quietLogger()), "GET", "/v1/history?range=hour").Body.String()
	for _, want := range []string{`"range":"hour"`, `"step_seconds":15`, `"start":"`, `"points":240`, `"metric":"cpu.usage_percent"`, `"label":"/srv/data"`, `"avg":[null,`, `"max":[null,`, `5e+11`} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %s", want)
		}
	}
	if strings.Contains(body, "NaN") {
		t.Error("body contains NaN, which is not JSON")
	}
	var raw struct {
		Series []struct {
			Label *string    `json:"label"`
			Avg   []*float64 `json:"avg"`
		} `json:"series"`
	}
	json.Unmarshal([]byte(body), &raw)
	if raw.Series[0].Label != nil {
		t.Error("a series with no label has a label field")
	}
	// The gap is inside the data, between real values.
	avg := raw.Series[0].Avg
	last := len(avg) - 1
	for last >= 0 && avg[last] == nil {
		last--
	}
	gaps := 0
	for i := last - 8; i >= 0 && i <= last; i++ {
		if avg[i] == nil {
			gaps++
		}
	}
	if last < 8 || gaps < 1 || gaps > 2 {
		t.Errorf("expected one missing step among the last nine; found %d (last value at %d)", gaps, last)
	}
}

func TestHistoryRangeMustBeOneOfTheFour(t *testing.T) {
	src := Sources{System: goodSystem(), History: recordedStore()}
	for _, path := range []string{
		"/v1/history",
		"/v1/history?range=",
		"/v1/history?range=year",
		"/v1/history?range=HOUR",
		"/v1/history?range=hour&range=day",
		"/v1/history?range=../../etc/passwd",
		"/v1/history?range=" + strings.Repeat("a", 5000),
		"/v1/history?from=0&to=99999999999",
	} {
		rec := do(t, NewHandler(src, quietLogger()), "GET", path)
		var e errorBody
		json.Unmarshal(rec.Body.Bytes(), &e)
		if rec.Code != http.StatusBadRequest || e.Error.Code != "bad_request" {
			t.Errorf("%.60s: %d %q", path, rec.Code, e.Error.Code)
		}
		if strings.Contains(rec.Body.String(), "passwd") || len(rec.Body.String()) > 300 {
			t.Errorf("%.60s: the error repeats the request: %.200s", path, rec.Body)
		}
	}
	if rec := do(t, NewHandler(src, quietLogger()), "POST", "/v1/history?range=hour"); rec.Code != http.StatusMethodNotAllowed && rec.Code != http.StatusNotFound {
		t.Errorf("POST: %d", rec.Code)
	}
}

func TestHistoryAbsentWhenNotKept(t *testing.T) {
	rec := do(t, NewHandler(Sources{System: goodSystem()}, quietLogger()), "GET", "/v1/history?range=hour")
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d", rec.Code)
	}
}

func TestForgetADiskThatIsGone(t *testing.T) {
	store := recordedStore()
	// "/" is mounted in goodSystem; "/srv/data" is recorded and gone.
	store.Record(time.Now(), []history.Sample{{Key: history.Key{Metric: history.MetricDisk, Label: "/"}, Value: 1e9}})
	may := func(login string) bool { return login == "you@example.com" }
	h := NewHandler(Sources{System: goodSystem(), History: store, HistoryMayForget: may}, quietLogger())
	gone, mounted := history.DiskID("/srv/data"), history.DiskID("/")

	labels := func(login string) (map[string]string, bool) {
		var got HistoryResponse
		json.Unmarshal(doFresh(t, h, login, "GET", "/v1/history?range=hour", "").Body.Bytes(), &got)
		out := map[string]string{}
		for _, s := range got.Series {
			if (s.Metric == history.MetricDisk) != (s.ID != "") {
				t.Errorf("%s %q has id %q", s.Metric, s.Label, s.ID)
			}
			if s.ID != "" {
				out[s.Label] = s.ID
			}
		}
		return out, got.MayForget
	}
	if l, may := labels("you@example.com"); !may || l["/srv/data"] != gone || l["/"] != mounted {
		t.Fatalf("before: %v %v", l, may)
	}
	if _, may := labels("alice@example.com"); may {
		t.Error("an account that may not change settings is told it may forget")
	}

	post := func(login, id string) int {
		return doFresh(t, h, login, "POST", "/v1/history/disks/"+id+"/forget", "").Code
	}
	// Who may not, may not; and nothing is removed.
	if code := post("alice@example.com", gone); code != http.StatusForbidden {
		t.Errorf("another account: %d", code)
	}
	// A disk that is mounted keeps its history.
	if code := post("you@example.com", mounted); code != http.StatusConflict {
		t.Errorf("a mounted disk: %d", code)
	}
	// The address takes an id and nothing else: not a mount point, not a path.
	for _, bad := range []string{"%2Fsrv%2Fdata", "srv", "..", strings.Repeat("a", 17), strings.ToUpper(gone), "0000000000000000", gone + "%00"} {
		if code := post("you@example.com", bad); code != http.StatusNotFound && code != http.StatusBadRequest {
			t.Errorf("id %q: %d", bad, code)
		}
	}
	if l, _ := labels("you@example.com"); len(l) != 2 {
		t.Fatalf("something was removed by a refused request: %v", l)
	}

	if code := post("you@example.com", gone); code != http.StatusNoContent {
		t.Fatalf("forgetting: %d", code)
	}
	for _, r := range history.Ranges {
		res, _ := store.Query(r.Name, time.Now())
		for _, s := range res.Series {
			if s.Key.Label == "/srv/data" {
				t.Errorf("%s still holds the disk", r.Name)
			}
		}
		if len(res.Series) != 2 {
			t.Errorf("%s: %d series left, want the CPU and /", r.Name, len(res.Series))
		}
	}
	if code := post("you@example.com", gone); code != http.StatusNotFound {
		t.Errorf("forgetting it twice: %d", code)
	}
}

func TestNobodyForgetsUnlessThePageMayChangeThings(t *testing.T) {
	store := recordedStore()
	h := NewHandler(Sources{System: goodSystem(), History: store}, quietLogger())
	var got HistoryResponse
	json.Unmarshal(doFresh(t, h, "you@example.com", "GET", "/v1/history?range=hour", "").Body.Bytes(), &got)
	if got.MayForget {
		t.Error("may_forget is true with page edits off")
	}
	if code := doFresh(t, h, "you@example.com", "POST", "/v1/history/disks/"+history.DiskID("/srv/data")+"/forget", "").Code; code != http.StatusForbidden {
		t.Errorf("status %d", code)
	}
	if res, _ := store.Query("hour", time.Now()); len(res.Series) != 2 {
		t.Error("the disk was forgotten")
	}
}
