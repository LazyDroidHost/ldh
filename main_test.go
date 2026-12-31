package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const siteJSON = `{"id":"main","name":"blog","repo":"me/blog","port":8090,"updates":"ask","singlePageApp":false,"localNetwork":false,
"temporaryAddress":false,"live":"v2","available":null,"versions":[{"id":"v2-b","tag":"v2","repo":"me/blog","installedAt":2000,"live":true},
{"id":"v1-a","tag":"v1","repo":"me/blog","installedAt":1000,"live":false}],"addresses":[{"kind":"domain","url":"https://blog.example.com"}],
"activity":"idle","percent":null,"checkedAt":1,"problems":[]}`

const statusJSON = `{"app":{"version":"1.0.0","update":{"available":"v1.1.0","activity":"idle","problem":null,"checkedAt":1}},
"phone":{"model":"Pixel","android":"16","batteryPercent":80,"charging":true,"batteryCelsius":30.5},
"domain":{"state":"problem","problem":"Waiting for a network.","routes":[]},"sites":[` + siteJSON + `]}`

// phone plays LazyDroidHost. answers has the answers to each request in order; the last one stays.
type phone struct {
	*httptest.Server
	t        *testing.T
	answers  map[string][]string
	requests []string
	// How often any key arrived.
	keys int
}

func newPhone(t *testing.T) *phone { return newPhoneWith(t, httptest.NewServer) }

func newPhoneWith(t *testing.T, start func(http.Handler) *httptest.Server) *phone {
	p := &phone{t: t, answers: map[string][]string{"GET sites": {"[" + siteJSON + "]"}, "GET status": {statusJSON}}}
	p.Server = start(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		what := r.Method + " " + strings.TrimPrefix(r.URL.RequestURI(), "/api/v1/")
		if r.Method != "GET" {
			p.requests = append(p.requests, strings.TrimSpace(what+" "+string(body)))
		}
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		if r.Header.Get("Authorization") != "" {
			p.keys++
		}
		if r.Header.Get("Authorization") != "Bearer good" {
			w.WriteHeader(401)
			io.WriteString(w, `{"error":"The key is missing or wrong."}`)
			return
		}
		left := p.answers[what]
		if len(left) == 0 {
			w.WriteHeader(404)
			io.WriteString(w, `{"error":"There is nothing at this address."}`)
			return
		}
		if len(left) > 1 {
			p.answers[what] = left[1:]
		}
		if left[0] == "" {
			w.WriteHeader(204)
			return
		}
		io.WriteString(w, left[0])
	}))
	t.Cleanup(p.Close)
	return p
}

// ldh runs the program against the phone, and returns what it printed.
func (p *phone) ldh(args ...string) (string, error) {
	return run(p.t, "", map[string]string{"LDH_URL": p.URL, "LDH_KEY": "good"}, args...)
}

func run(t *testing.T, input string, env map[string]string, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	a := &app{in: strings.NewReader(input), out: &out, err: io.Discard, config: filepath.Join(t.TempDir(), "x", "login.json"), env: func(name string) string { return env[name] }}
	if file := env["config"]; file != "" {
		a.config = file
	}
	a.secret = func(string) (string, error) { return env["secret"], nil }
	err := a.run(args)
	return out.String(), err
}

func wantError(t *testing.T, err error, text string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), text) {
		t.Fatalf("want an error with %q, got %v", text, err)
	}
}

func contains(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, part := range parts {
		if !strings.Contains(text, part) {
			t.Errorf("%q is missing in:\n%s", part, text)
		}
	}
}

func TestLogin(t *testing.T) {
	p := newPhone(t)
	file := filepath.Join(t.TempDir(), "ldh", "login.json")
	env := map[string]string{"config": file, "secret": "bad"}
	_, err := run(t, "", env, "login", p.URL+"/some/page")
	wantError(t, err, "The key is missing or wrong.")
	if _, err := os.Stat(file); err == nil {
		t.Fatal("saved a wrong key")
	}
	_, err = run(t, "", env, "status")
	wantError(t, err, "ldh login <address>")

	env["secret"] = "good"
	out, err := run(t, "", env, "login", p.URL+"/some/page")
	if err != nil {
		t.Fatal(err)
	}
	contains(t, out, "Connected to Pixel")
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("others can read the key: %v", info.Mode())
	}
	if out, err = run(t, "", env, "status"); err != nil {
		t.Fatal(err)
	}
	contains(t, out, "Pixel, Android 16, battery 80% and charging, 30 °C", "v1.1.0 of the app is ready", "Waiting for a network.",
		"me/blog  v2       8090  https://blog.example.com")
	if _, err := run(t, "", env, "logout"); err != nil {
		t.Fatal(err)
	}
	_, err = run(t, "", env, "status")
	wantError(t, err, "ldh login <address>")
}

func TestStartAndStop(t *testing.T) {
	p := newPhone(t)
	for _, command := range []string{"start", "stop"} {
		_, err := p.ldh(command)
		wantError(t, err, "needs a newer version")
	}
	if len(p.requests) != 0 {
		t.Errorf("asked an old phone for %q", p.requests)
	}
	awake, asleep := strings.Replace(statusJSON, "{", `{"awake":true,`, 1), strings.Replace(statusJSON, "{", `{"awake":false,`, 1)
	p.answers["GET status"], p.answers["POST start"], p.answers["POST stop"] = []string{awake}, []string{awake}, []string{asleep}
	out, err := p.ldh("stop")
	if err != nil {
		t.Fatal(err)
	}
	contains(t, out, "are asleep", "ldh start")
	if out, _ = p.ldh("status"); strings.Contains(out, "asleep") {
		t.Errorf("awake, but says:\n%s", out)
	}
	p.answers["GET status"] = []string{asleep}
	out, _ = p.ldh("status")
	contains(t, out, "The websites are asleep")
	if out, err = p.ldh("start"); err != nil {
		t.Fatal(err)
	}
	contains(t, out, "are awake.")
	if !slices.Equal(p.requests, []string{"POST stop", "POST start"}) {
		t.Errorf("sent %q", p.requests)
	}
	p.answers["POST start"] = []string{asleep}
	_, err = p.ldh("start")
	wantError(t, err, "still at it")
}

func TestAddresses(t *testing.T) {
	for given, want := range map[string]string{
		"192.168.1.50:8089": "http://192.168.1.50:8089", "localhost:8089": "http://localhost:8089", "[::1]:8089": "http://[::1]:8089",
		"admin.example.com": "https://admin.example.com", "https://admin.example.com/x?y#z": "https://admin.example.com",
		"http://phone.lan:8089/": "http://phone.lan:8089",
	} {
		c, err := newClient(login{Address: given})
		if err != nil || c.address.String() != want {
			t.Errorf("%s: want %s, got %v, %v", given, want, c, err)
		}
	}
	for _, given := range []string{"", "ftp://x", "http://", "::"} {
		if _, err := newClient(login{Address: given}); err == nil {
			t.Errorf("%q should be refused", given)
		}
	}
}

func TestWaitsUntilInstalled(t *testing.T) {
	p := newPhone(t)
	step := func(activity, checked, live string) string {
		s := strings.Replace(siteJSON, `"activity":"idle"`, `"activity":"`+activity+`"`, 1)
		s = strings.Replace(s, `"checkedAt":1`, `"checkedAt":`+checked, 1)
		return strings.Replace(s, `"live":"v2"`, `"live":"`+live+`"`, 1)
	}
	p.answers["POST sites/main/install"] = []string{siteJSON}
	p.answers["GET sites/main"] = []string{step("idle", "1", "v2"), step("downloading", "1", "v2"), step("idle", "2", "v3")}
	for _, name := range []string{"main", "BLOG", "me/blog", "8090"} {
		out, err := p.ldh("install", name)
		if err != nil {
			t.Fatal(err)
		}
		contains(t, out, "blog is at v3.")
	}

	p.answers["GET sites/main"] = []string{strings.Replace(step("idle", "3", "v2"), `"problems":[]`, `"problems":["v3 was refused."]`, 1)}
	_, err := p.ldh("install", "main")
	wantError(t, err, "v3 was refused.")
	_, err = p.ldh("install", "nothing")
	wantError(t, err, `no website "nothing"`)
}

func TestSaysWhatCantBeUsed(t *testing.T) {
	p := newPhone(t)
	const warning = "Not everything in the file _headers can be used. Line 3: Set-Cookie can't be changed."
	with := func(version string) string {
		return strings.Replace(siteJSON, `"tag":"`+version+`",`, `"tag":"`+version+`","warning":"`+warning+`",`, 1)
	}
	// The website works, so none of these is a failure.
	run := func(live string, words ...string) string {
		p.answers["POST sites/main/install"] = []string{live}
		p.answers["POST sites/main/versions/v2-b/activate"] = []string{live}
		p.answers["GET sites"] = []string{"[" + live + "]"}
		p.answers["GET status"] = []string{strings.Replace(statusJSON, siteJSON, live, 1)}
		p.answers["GET sites/main"] = []string{live, strings.Replace(live, `"checkedAt":1`, `"checkedAt":2`, 1)}
		out, err := p.ldh(words...)
		if err != nil {
			t.Fatal(words, err)
		}
		return out
	}
	for _, words := range [][]string{{"install", "blog"}, {"rollback", "blog", "v2"}, {"show", "blog"}, {"status"}} {
		if out := run(with("v2"), words...); strings.Count(out, "blog: "+warning) != 1 {
			t.Errorf("%q doesn't say it once:\n%s", words, out)
		}
		// An older version doesn't matter while it isn't live.
		if out := run(with("v1"), words...); strings.Contains(out, "_headers") {
			t.Errorf("%q warns about a version that isn't live:\n%s", words, out)
		}
	}
}

func TestAdd(t *testing.T) {
	p := newPhone(t)
	p.answers["POST sites"] = []string{strings.Replace(siteJSON, `"checkedAt":1`, `"checkedAt":null`, 1)}
	p.answers["GET sites/main"] = []string{p.answers["POST sites"][0], siteJSON}
	if _, err := p.ldh("add", "me/blog", "port=8095", "updates=off", "local-network=on"); err != nil {
		t.Fatal(err)
	}
	want := `POST sites {"localNetwork":true,"port":8095,"repo":"me/blog","updates":"off"}`
	if !slices.Equal(p.requests, []string{want}) {
		t.Errorf("sent %q", p.requests)
	}
	for _, word := range []string{"port", "colour=red", "=x"} {
		_, err := p.ldh("add", "me/blog", word)
		wantError(t, err, "isn't a setting with a value")
	}
}

func TestMovesAWebsite(t *testing.T) {
	p := newPhone(t)
	p.answers["PATCH sites/main"] = []string{siteJSON}
	if _, err := p.ldh("set", "blog", "position=2"); err != nil {
		t.Fatal(err)
	}
	if want := `PATCH sites/main {"position":2}`; !slices.Equal(p.requests, []string{want}) {
		t.Errorf("sent %q", p.requests)
	}
}

func TestRollback(t *testing.T) {
	p := newPhone(t)
	back := strings.NewReplacer(`"live":true`, `"live":false`, `"live":false`, `"live":true`).Replace(siteJSON)
	p.answers["POST sites/main/versions/v1-a/activate"] = []string{siteJSON}
	for _, args := range [][]string{{"rollback", "blog"}, {"rollback", "blog", "v1"}} {
		p.answers["GET sites"] = []string{"[" + siteJSON + "]", "[" + siteJSON + "]", "[" + back + "]"}
		out, err := p.ldh(args...)
		if err != nil {
			t.Fatal(err)
		}
		contains(t, out, "blog is at v1.")
	}
	p.answers["GET sites/main"] = []string{siteJSON}
	p.answers["GET sites"] = []string{"[" + strings.Replace(back, `"repo":"me/blog","installedAt":2000`, `"repo":"me/old","installedAt":2000`, 1) + "]"}
	out, err := p.ldh("show", "blog")
	if err != nil {
		t.Fatal(err)
	}
	contains(t, out, "v2 of me/old, installed", "v1, installed")
	_, err = p.ldh("rollback", "blog")
	wantError(t, err, "doesn't have that version")
}

func TestRemoveAsks(t *testing.T) {
	p := newPhone(t)
	p.answers["DELETE sites/main"] = []string{""}
	env := map[string]string{"LDH_URL": p.URL, "LDH_KEY": "good"}
	for input, text := range map[string]string{"": "Use --yes", "n\n": "nothing changed", "\n": "nothing changed"} {
		_, err := run(t, input, env, "remove", "blog")
		wantError(t, err, text)
	}
	if len(p.requests) > 0 {
		t.Fatalf("sent %q", p.requests)
	}
	if _, err := run(t, "y\n", env, "remove", "blog"); err != nil {
		t.Error(err)
	}
	if _, err := p.ldh("remove", "--yes", "blog"); err != nil {
		t.Error(err)
	}
	if len(p.requests) != 2 {
		t.Errorf("sent %q", p.requests)
	}
}

func TestSettingsAndBackup(t *testing.T) {
	p := newPhone(t)
	p.answers["PATCH settings"] = []string{`{"startWithPhone":true,"appUpdates":"off","ownDomain":false,"hasTunnelToken":true}`}
	out, err := p.ldh("settings", "app-updates=off", "own-domain=off")
	if err != nil {
		t.Fatal(err)
	}
	contains(t, out, "tunnel token      saved")
	p.answers["GET backup"] = []string{`{"app":"LazyDroidHost"}`}
	p.answers["PUT backup"] = []string{"[]"}
	file := filepath.Join(t.TempDir(), "backup.json")
	if _, err := p.ldh("backup", file); err != nil {
		t.Fatal(err)
	}
	if _, err := p.ldh("restore", file, "--yes"); err != nil {
		t.Fatal(err)
	}
	want := []string{`PATCH settings {"appUpdates":"off","ownDomain":false}`, `PUT backup {"app":"LazyDroidHost"}`}
	if !slices.Equal(p.requests, want) {
		t.Errorf("sent %q", p.requests)
	}
}

func TestUpdate(t *testing.T) {
	p := newPhone(t)
	p.answers["POST app/check"] = []string{"{}"}
	p.answers["POST app/install"] = []string{"{}"}
	checked := strings.Replace(statusJSON, `"checkedAt":1}},`, `"checkedAt":2}},`, 1)
	p.answers["GET status"] = []string{statusJSON, statusJSON, checked, checked, strings.Replace(checked, `"version":"1.0.0"`, `"version":"1.1.0"`, 1)}
	out, err := p.ldh("update")
	if err != nil {
		t.Fatal(err)
	}
	contains(t, out, "LazyDroidHost 1.1.0 is running.")
	p.answers["GET status"] = []string{statusJSON, strings.Replace(checked, `"available":"v1.1.0"`, `"available":null`, 1)}
	if out, err = p.ldh("update"); err != nil {
		t.Fatal(err)
	}
	contains(t, out, "1.0.0 is the newest version.")
}

// runnersJSON is a status with Runners. The app itself is up to date.
func runnersJSON(outdated string, alone bool, updating string) string {
	s := strings.Replace(statusJSON, `"available":"v1.1.0"`, `"available":null`, 1)
	s = strings.Replace(s, `"checkedAt":1}},`, `"checkedAt":2}},`, 1)
	return strings.TrimSuffix(s, "}") + `,"runners":[{"number":1,"version":3,"sites":["main"]},{"number":2,"version":2,"sites":[]}],
	"runnerUpdates":{"newest":3,"outdated":` + outdated + `,"alone":` + strconv.FormatBool(alone) + `,"updating":` + updating + `,"problem":null}}`
}

func TestRunners(t *testing.T) {
	p := newPhone(t)
	_, err := p.ldh("runners")
	wantError(t, err, "needs a newer version")
	p.answers["GET status"] = []string{runnersJSON("[2]", true, "null")}
	out, err := p.ldh("runners")
	if err != nil {
		t.Fatal(err)
	}
	contains(t, out, "1       3              blog", "2       2, 3 is ready  nothing", "ldh update")
	if out, err = p.ldh("status"); err != nil {
		t.Fatal(err)
	}
	contains(t, out, "Runner 2 needs an update: ldh update")
	if out, err = p.ldh("runners", "--json"); err != nil || !strings.HasPrefix(out, `[{"number":1`) {
		t.Fatal(out, err)
	}
	if got := needUpdate([]int{1, 2, 4}); got != "Runners 1, 2 and 4 need an update" {
		t.Error(got)
	}
}

func TestUpdatesRunnersToo(t *testing.T) {
	p := newPhone(t)
	p.answers["POST app/check"] = []string{"{}"}
	p.answers["POST runners/update"] = []string{"{}"}
	old := runnersJSON("[1,2]", true, "null")
	p.answers["GET status"] = []string{statusJSON, old, old, runnersJSON("[1,2]", true, "1"), runnersJSON("[2]", true, "2"), runnersJSON("[]", true, "null")}
	out, err := p.ldh("update")
	if err != nil {
		t.Fatal(err)
	}
	contains(t, out, "1.0.0 is the newest version.", "All Runners are up to date.")
	if !slices.Contains(p.requests, "POST runners/update") {
		t.Errorf("sent %q", p.requests)
	}

	// Android wants somebody at the phone, although it said that it wouldn't.
	p.answers["GET status"] = []string{statusJSON, old}
	_, err = p.ldh("update")
	wantError(t, err, "Runners 1 and 2 need an update still")

	// They don't need GitHub.
	offline := strings.Replace(old, `"problem":null,"checkedAt":2`, `"problem":"Can't reach GitHub.","checkedAt":2`, 1)
	p.answers["GET status"] = []string{statusJSON, offline, runnersJSON("[]", true, "null")}
	out, err = p.ldh("update")
	wantError(t, err, "Can't reach GitHub.")
	contains(t, out, "All Runners are up to date.")

	p.requests = nil
	p.answers["GET status"] = []string{statusJSON, runnersJSON("[2]", false, "null")}
	if out, err = p.ldh("update"); err != nil {
		t.Fatal(err)
	}
	contains(t, out, "Runner 2 needs an update too. Somebody has to tap Update on the phone")
	if slices.Contains(p.requests, "POST runners/update") {
		t.Errorf("sent %q", p.requests)
	}
}

func TestNames(t *testing.T) {
	p := newPhone(t)
	named := strings.Replace(siteJSON, `"name":"blog"`, `"name":"My blog","displayName":"My blog","movedTo":"me/new"`, 1)
	p.answers["PATCH sites/main"] = []string{named}
	out, err := p.ldh("set", "blog", "name=on")
	if err != nil {
		t.Fatal(err)
	}
	contains(t, out, "name               My blog", "My blog: its repository is now called me/new: ldh set main repo=me/new")
	p.answers["GET sites"] = []string{"[" + named + "]"}
	if _, err := p.ldh("set", "my blog", "name="); err != nil {
		t.Fatal(err)
	}
	want := []string{`PATCH sites/main {"displayName":"on"}`, `PATCH sites/main {"displayName":""}`}
	if !slices.Equal(p.requests, want) {
		t.Errorf("sent %q", p.requests)
	}
}

func TestAsksForTheData(t *testing.T) {
	const program = `"activity":"idle","program":{"state":"running","runner":1,"signer":null,"trial":false}`
	plain := strings.Replace(siteJSON, `"name":"blog"`, `"name":"blog","displayName":null,"movedTo":"me/new"`, 1)
	web := strings.Replace(plain, `"activity":"idle"`, program, 1)
	older := strings.Replace(siteJSON, `"activity":"idle"`, program, 1)
	for _, one := range []struct{ site, input, words, want string }{
		{web, "y\n", "repo=me/other", `{"keepData":true,"repo":"me/other"}`},
		{web, "n\n", "repo=me/other", `{"keepData":false,"repo":"me/other"}`},
		// Nobody there, as in a script. --yes is no answer to this.
		{web, "", "repo=me/other", `{"repo":"me/other"}`},
		{web, "y\n", "repo=me/other --yes", `{"repo":"me/other"}`},
		{web, "", "repo=me/other keep-data=on", `{"keepData":true,"repo":"me/other"}`},
		// GitHub itself says that it's the same one.
		{web, "n\n", "repo=me/new", `{"keepData":true,"repo":"me/new"}`},
		{web, "y\n", "repo=Me/Blog", `{"repo":"Me/Blog"}`},
		{web, "y\n", "port=8095", `{"port":8095}`},
		{strings.Replace(web, `"movedTo"`, `"earlierRepos":["me/old"],"movedTo"`, 1), "n\n", "repo=me/Old", `{"repo":"me/Old"}`},
		// A website without a program has no data, and an older phone doesn't know this.
		{plain, "y\n", "repo=me/other", `{"repo":"me/other"}`},
		{older, "y\n", "repo=me/other", `{"repo":"me/other"}`},
	} {
		p := newPhone(t)
		p.answers["GET sites"] = []string{"[" + one.site + "]"}
		p.answers["PATCH sites/main"] = []string{one.site}
		p.answers["GET sites/main"] = []string{strings.Replace(one.site, `"checkedAt":1`, `"checkedAt":2`, 1)}
		args := append([]string{"set", "main"}, strings.Fields(one.words)...)
		if _, err := run(t, one.input, map[string]string{"LDH_URL": p.URL, "LDH_KEY": "good"}, args...); err != nil {
			t.Fatal(one, err)
		}
		if want := []string{"PATCH sites/main " + one.want}; !slices.Equal(p.requests, want) {
			t.Errorf("%s with %q sent %q", one.words, one.input, p.requests)
		}
	}
}

func TestCloudflareAccess(t *testing.T) {
	stranger := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { t.Errorf("the key went to %s", r.URL) }))
	defer stranger.Close()
	var id string
	access := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id = r.Header.Get("CF-Access-Client-Id"); r.Header.Get("CF-Access-Client-Secret") == "s" {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, statusJSON)
			return
		}
		http.Redirect(w, r, stranger.URL+"/team.cloudflareaccess.com/login", http.StatusFound)
	}))
	defer access.Close()
	env := map[string]string{"LDH_URL": access.URL, "LDH_KEY": "good", "LDH_CERTIFICATE": showFingerprint(sha256.Sum256(access.Certificate().Raw))}
	_, err := run(t, "", env, "status")
	wantError(t, err, "ldh login --access")
	env["LDH_ACCESS_ID"], env["LDH_ACCESS_SECRET"] = "i", "s"
	if _, err := run(t, "", env, "status"); err != nil || id != "i" {
		t.Errorf("%v, ID %q", err, id)
	}
}

func TestCloudflareAccessNeedsHTTPS(t *testing.T) {
	p := newPhone(t)
	inside, answered := p.Config.Handler, 0
	p.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answered++
		for name := range r.Header {
			if strings.HasPrefix(strings.ToLower(name), "cf-access") {
				t.Errorf("sent %s without encryption", name)
			}
		}
		inside.ServeHTTP(w, r)
	})
	env := map[string]string{"LDH_URL": p.URL, "LDH_KEY": "good", "LDH_ACCESS_ID": "i", "LDH_ACCESS_SECRET": "s"}
	if _, err := run(t, "", env, "status"); err != nil {
		t.Fatal(err)
	}
	// Also with a login from before.
	c := newComputer(t)
	if err := os.MkdirAll(filepath.Dir(c.env["config"]), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.env["config"], []byte(`{"name":"attic","address":"`+p.URL+`","key":"good","accessId":"i","accessSecret":"s"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c.ldh("status")
	c.ldh("login", "attic")
	if answered != 3 {
		t.Errorf("%d requests, not 3", answered)
	}

	for _, args := range [][]string{{"login", "--access", "attic"}, {"login", "--access", "cellar", p.URL}} {
		wantError(t, neverAsks(t, c.env["config"], nil, args...), "Cloudflare Access only works with an https address")
	}
	if answered != 3 {
		t.Error("sent something anyway")
	}
}

// neverAsks fails if the command wants to know a secret.
func neverAsks(t *testing.T, config string, env map[string]string, args ...string) error {
	t.Helper()
	a := &app{in: strings.NewReader(""), out: io.Discard, err: io.Discard, config: config, env: func(name string) string { return env[name] }}
	a.secret = func(question string) (string, error) {
		t.Errorf("asked %q", question)
		return "", nil
	}
	return a.run(args)
}

func TestToken(t *testing.T) {
	p := newPhone(t)
	err := neverAsks(t, filepath.Join(t.TempDir(), "login.json"), map[string]string{"LDH_URL": p.URL, "LDH_KEY": "good"}, "token")
	wantError(t, err, "a tunnel token can only be changed over https")
	if p.keys != 0 || len(p.requests) != 0 {
		t.Errorf("sent %q", p.requests)
	}

	p = newPhoneWith(t, httptest.NewTLSServer)
	p.answers["PATCH settings"] = []string{"{}"}
	env := map[string]string{"LDH_URL": p.URL, "LDH_KEY": "good", "LDH_CERTIFICATE": fingerprintOf(p), "secret": "tunnel"}
	if _, err := run(t, "", env, "token"); err != nil {
		t.Fatal(err)
	}
	if want := []string{`PATCH settings {"tunnelToken":"tunnel"}`}; !slices.Equal(p.requests, want) {
		t.Errorf("sent %q", p.requests)
	}
}

// guard plays Cloudflare Access: it lets only the right service token through to the phone.
func guard(t *testing.T, p *phone, refuse http.HandlerFunc) *httptest.Server {
	inside := p.Config.Handler
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("CF-Access-Client-Id") == "id.access" && r.Header.Get("CF-Access-Client-Secret") == "hush" {
			inside.ServeHTTP(w, r)
			return
		}
		if r.Header.Get("Authorization") != "" && r.Header.Get("CF-Access-Client-Id") == "" {
			t.Error("showed Cloudflare the key without a service token")
		}
		w.Header().Set("Cf-Ray", "1234-MNL")
		refuse(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

func TestLoginNoticesCloudflareAccess(t *testing.T) {
	for name, refuse := range map[string]http.HandlerFunc{
		"people can log in": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://team.cloudflareaccess.com/cdn-cgi/access/login", http.StatusFound)
		},
		"only service tokens": func(w http.ResponseWriter, r *http.Request) { http.Error(w, "Forbidden", http.StatusForbidden) },
	} {
		t.Run(name, func(t *testing.T) {
			s := guard(t, newPhone(t), refuse)
			fingerprint := showFingerprint(sha256.Sum256(s.Certificate().Raw))
			file := filepath.Join(t.TempDir(), "ldh", "login.json")
			var asked []string
			answers := map[string]string{"Client ID": "id.access", "Client secret": "hush", "Key": "good"}
			ldh := func(args ...string) (string, error) {
				var out bytes.Buffer
				asked = nil
				a := &app{in: strings.NewReader(""), out: &out, err: io.Discard, config: file, env: func(string) string { return "" }}
				a.secret = func(question string) (string, error) {
					for start, answer := range answers {
						if strings.HasPrefix(question, start) {
							asked = append(asked, start)
							return answer, nil
						}
					}
					t.Errorf("asked %q", question)
					return "", nil
				}
				err := a.run(args)
				return out.String(), err
			}
			if _, err := ldh("login", "--certificate", fingerprint, "attic", s.URL); err != nil {
				t.Fatal(err)
			}
			if want := []string{"Client ID", "Client secret", "Key"}; !slices.Equal(asked, want) {
				t.Errorf("asked for %q, not %q", asked, want)
			}
			if out, err := ldh("status"); err != nil || !strings.Contains(out, "Pixel") {
				t.Fatal(out, err)
			}
			// After a new key, the service token is still good.
			if _, err := ldh("login", "attic"); err != nil || !slices.Equal(asked, []string{"Key"}) {
				t.Errorf("asked for %q: %v", asked, err)
			}
			answers["Client secret"] = "expired"
			_, err := ldh("login", "--access", "attic")
			wantError(t, err, "doesn't accept the service token")
		})
	}
}

func TestJSONAndMistakes(t *testing.T) {
	p := newPhone(t)
	out, err := p.ldh("status", "--json")
	if err != nil || !json.Valid([]byte(out)) {
		t.Errorf("%v: %s", err, out)
	}
	for text, args := range map[string][]string{"no command": {"fly"}, "needs other words": {"show"}, "not defined": {"status", "--fast"}} {
		_, err := p.ldh(args...)
		wantError(t, err, text)
	}
	if out, err := run(t, "", nil); err != nil || !strings.Contains(out, "ldh login") {
		t.Errorf("no help: %v", err)
	}
}

const statsJSON = `{"site":null,"range":"7d","collecting":true,"total":{"requests":1234567,"visitors":1234,"views":3000,"bytes":5400000,"bots":12,"errors":3,
"medianMs":0.4,"slowMs":1500.2,"cpuMs":10},"series":[],"pages":[{"name":"/a","count":7}],"missing":[{"name":"/gone","count":2}],
"referrers":[{"name":"news.example.com","count":5}],"countries":[],"statuses":[],
"sites":[{"id":"main","name":"blog","total":{"requests":1,"visitors":2,"views":3,"bytes":999}},{"id":"x","name":"shop","total":{}}]}`

const usageJSON = `"usage":{"cpuPercent":2.55,"memoryBytes":180000000,"diskBytes":1500000000,"parts":[
{"kind":"site","site":"main","cpuPercent":0.01,"memoryBytes":null,"diskBytes":3300},{"kind":"shared","site":null,"cpuPercent":2.5,"memoryBytes":180000000,"diskBytes":null}]}`

func TestStats(t *testing.T) {
	p := newPhone(t)
	p.answers["GET stats?range=7d"] = []string{statsJSON}
	p.answers["GET sites/main/stats?range=24h"] = []string{strings.Replace(statsJSON, `"collecting":true`, `"collecting":false`, 1)}
	p.answers["DELETE sites/main/stats"] = []string{""}
	p.answers["GET status"] = []string{strings.Replace(statusJSON, `"sites":`, `"settings":{"statistics":true},`+usageJSON+`,"sites":`, 1)}

	out, err := p.ldh("stats", "--range", "7d")
	if err != nil {
		t.Fatal(err)
	}
	contains(t, out, "All websites, the last 7 days", "blog     2         3           1         999 B   0       -        -",
		"all      1,234     3,000       1.2M      5.4 MB  3       <1 ms    1.5 s", "12 of the requests came from bots.", "news.example.com  5",
		"blog           <0.1%      -       3.3 kB", "all            2.5%       180 MB  1.5 GB")
	if strings.Contains(out, "/gone") || strings.Contains(out, "Nothing new") {
		t.Errorf("too much in:\n%s", out)
	}
	if out, err = p.ldh("stats", "blog"); err != nil {
		t.Fatal(err)
	}
	contains(t, out, "me/blog, the last 24 hours", "PAGES\n/a  7", "NOT FOUND\n/gone  2", "ldh settings statistics=on")
	if out, err = p.ldh("stats", "--json", "--range=7d"); err != nil || !strings.HasPrefix(out, `{"site":null`) {
		t.Errorf("%v: %s", err, out)
	}
	if out, err = p.ldh("status"); err != nil {
		t.Fatal(err)
	}
	contains(t, out, "Needs 2.5% of the processor, 180 MB of memory, 1.5 GB of storage", "VISITORS 24H")
	_, err = p.ldh("stats", "--range", "1y")
	wantError(t, err, "24h, 7d, 30d or 12m")
	_, err = p.ldh("clear-stats", "blog")
	wantError(t, err, "Use --yes")
	if _, err = p.ldh("clear-stats", "blog", "--yes"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.requests, []string{"DELETE sites/main/stats"}) {
		t.Errorf("sent %q", p.requests)
	}
	// A phone with an older app.
	_, err = p.ldh("stats", "--range", "30d")
	wantError(t, err, "too old")
}

func TestLogs(t *testing.T) {
	p := newPhone(t)
	request := `{"n":7,"time":1000,"kind":"request","text":"","error":true,"request":{"method":"GET","path":"/a","status":404,"bytes":1200,"ms":3.2,"country":"PH","bot":true}}`
	event := `{"n":6,"time":900,"kind":"website","text":"v2 was\u001b[2J\ninstalled.","error":false,"request":null}`
	p.answers["GET sites/main/log?limit=2"] = []string{`{"entries":[` + request + `],"more":true}`}
	p.answers["GET sites/main/log?limit=1&before=7"] = []string{`{"entries":[` + event + `],"more":true}`}
	out, err := p.ldh("logs", "blog", "--lines", "2")
	if err != nil {
		t.Fatal(err)
	}
	contains(t, out, "404  GET /a  1.2 kB  3 ms  PH  bot\n", "  v2 was[2J\n    installed.\n")
	if strings.Index(out, "installed") > strings.Index(out, "404") {
		t.Errorf("the newest one isn't at the end:\n%s", out)
	}

	p.answers["GET log?limit=50&errors=true&bots=false"] = []string{`{"entries":[` + request + `],"more":false}`}
	out, err = p.ldh("logs", "--errors", "--no-bots", "--json")
	if err != nil || strings.TrimSpace(out) != request {
		t.Errorf("got %q, %v", out, err)
	}

	// Goes on after an answer without anything new, and ends when the key no longer works.
	p.answers["GET log?limit=50"] = []string{`{"entries":[` + event + `],"more":false}`}
	p.answers["GET log?limit=1000&after=6"] = []string{`{"entries":[],"more":false}`, `{"entries":[` + request + `],"more":false}`}
	out, err = p.ldh("logs", "--follow")
	wantError(t, err, "There is nothing at this address.")
	contains(t, out, "installed.", "404  GET /a")

	_, err = p.ldh("logs", "--lines", "0")
	wantError(t, err, "--lines has to be a number")
	_, err = p.ldh("logs", "blog")
	wantError(t, err, "too old")

	p.answers["DELETE sites/main/log"] = []string{""}
	if _, err := p.ldh("clear-log", "blog", "--yes"); err != nil {
		t.Fatal(err)
	}
	p.answers["PATCH settings"] = []string{`{"appLogDays":90,"siteLogDays":0}`}
	out, err = p.ldh("settings", "app-log-days=90", "website-log-days=0")
	if err != nil {
		t.Fatal(err)
	}
	contains(t, out, "app-log-days      90", "website-log-days  0")
	if want := []string{"DELETE sites/main/log", `PATCH settings {"appLogDays":90,"siteLogDays":0}`}; !slices.Equal(p.requests, want) {
		t.Errorf("sent %q", p.requests)
	}
}

func TestOwnCertificate(t *testing.T) {
	p := newPhoneWith(t, httptest.NewTLSServer)
	fingerprint := showFingerprint(sha256.Sum256(p.Certificate().Raw))
	other := strings.Repeat("AB:", 31) + "AB"
	env := map[string]string{"config": filepath.Join(t.TempDir(), "ldh", "login.json"), "secret": "good"}

	// Nobody has compared it, or says that it's another one. --yes isn't enough.
	for _, input := range []string{"", "n\n"} {
		_, err := run(t, input, env, "login", "attic", p.URL, "--yes")
		wantError(t, err, "not connected, and nothing was sent")
	}
	_, err := run(t, "y\n", env, "login", "attic", p.URL, "--certificate", other)
	wantError(t, err, "another certificate")
	_, err = run(t, "", env, "login", "attic", p.URL, "--certificate", "AB:CD")
	wantError(t, err, "isn't a SHA-256 fingerprint")
	_, err = run(t, "", map[string]string{"LDH_URL": p.URL, "LDH_KEY": "good"}, "status")
	wantError(t, err, "that you haven't compared, so nothing was sent")
	_, err = run(t, "", map[string]string{"LDH_URL": p.URL, "LDH_KEY": "good", "LDH_CERTIFICATE": other}, "status")
	wantError(t, err, "that you haven't compared, so nothing was sent")
	if p.keys != 0 {
		t.Fatalf("the key went out %d times", p.keys)
	}

	if _, err := run(t, "y\n", env, "login", "attic", p.URL); err != nil {
		t.Fatal(err)
	}
	out, err := run(t, "", env, "status")
	if err != nil {
		t.Fatal(err)
	}
	contains(t, out, "attic: Pixel")
	// It's known now, so there is no question.
	if _, err := run(t, "", env, "login", "attic"); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, "", env, "login", "cellar", p.URL, "--certificate", strings.ToLower(strings.ReplaceAll(fingerprint, ":", ""))); err != nil {
		t.Fatal(err)
	}
	if out, err = run(t, "", map[string]string{"LDH_URL": p.URL, "LDH_KEY": "good", "LDH_CERTIFICATE": fingerprint}, "status"); err != nil {
		t.Fatal(err)
	}
	contains(t, out, "Pixel")
}

// authority signs certificates that this computer trusts during the tests. Go allows to set that only once.
var authority = sync.OnceValues(func() (*x509.Certificate, *ecdsa.PrivateKey) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test authority"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		panic(err)
	}
	root, err := x509.ParseCertificate(raw)
	if err != nil {
		panic(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	x509.SetFallbackRoots(pool)
	return root, key
})

// newTrustedPhone has a certificate that this computer trusts, like one from Let's Encrypt.
func newTrustedPhone(t *testing.T) *phone {
	t.Setenv("GODEBUG", "x509usefallbackroots=1")
	root, rootKey := authority()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	raw, err := x509.CreateCertificate(rand.Reader, template, root, key.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	return newPhoneWith(t, func(handler http.Handler) *httptest.Server {
		s := httptest.NewUnstartedServer(handler)
		s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{raw}, PrivateKey: key}}}
		s.StartTLS()
		return s
	})
}

func fingerprintOf(p *phone) string {
	return showFingerprint(sha256.Sum256(p.TLS.Certificates[0].Certificate[0]))
}

func TestStrictPin(t *testing.T) {
	p := newTrustedPhone(t)
	leaf, err := x509.ParseCertificate(p.TLS.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	root, _ := authority()
	state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf, root}, VerifiedChains: [][]*x509.Certificate{{leaf, root}}}
	if err := verify(state, "127.0.0.1"); err != nil {
		t.Fatal("this computer should trust it:", err)
	}
	if err := trusted(state, sha256.Sum256(leaf.Raw)); err != nil {
		t.Error("refused the right one:", err)
	}
	// Neither another one, nor the one that has signed it.
	for _, pinned := range [][sha256.Size]byte{{1, 2, 3}, sha256.Sum256(root.Raw)} {
		if err := trusted(state, pinned); !errors.Is(err, errOtherCertificate) {
			t.Errorf("allowed another one: %v", err)
		}
	}
	if err := trusted(tls.ConnectionState{}, sha256.Sum256(nil)); !errors.Is(err, errOtherCertificate) {
		t.Errorf("allowed none at all: %v", err)
	}

	env := map[string]string{"LDH_URL": p.URL, "LDH_KEY": "good"}
	if _, err := run(t, "", env, "status"); err != nil {
		t.Fatal("this computer should trust it:", err)
	}
	p.keys = 0
	env["LDH_CERTIFICATE"] = strings.Repeat("AB", 32)
	_, err = run(t, "", env, "status")
	wantError(t, err, "that you haven't compared, so nothing was sent")
	if p.keys != 0 {
		t.Error("the key went out")
	}
	env["LDH_CERTIFICATE"] = fingerprintOf(p)
	if _, err := run(t, "", env, "status"); err != nil {
		t.Error(err)
	}
}

func TestStrictLogin(t *testing.T) {
	p := newTrustedPhone(t)
	fingerprint, other := fingerprintOf(p), strings.Repeat("AB:", 31)+"AB"
	c := newComputer(t)
	// It counts even though this computer trusts the certificate.
	c.fails("isn't a SHA-256 fingerprint", "login", "attic", p.URL, "--certificate", "AB:CD")
	c.fails("another certificate, with the fingerprint\n"+fingerprint, "login", "attic", p.URL, "--certificate", other)
	if p.keys != 0 {
		t.Fatalf("the key went out %d times", p.keys)
	}
	c.ldh("login", "attic", p.URL)
	if strings.Contains(c.file(), `"certificate"`) {
		t.Error("saved a certificate that nobody asked for:", c.file())
	}
	c.ldh("login", "attic", p.URL, "--certificate", fingerprint)
	contains(t, c.file(), fingerprint)
	c.ldh("status")
	c.ldh("login", "attic")
	contains(t, c.file(), fingerprint)

	// The saved one is another one now.
	before := strings.Replace(c.file(), fingerprint, other, 1)
	if err := os.WriteFile(c.env["config"], []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	p.keys = 0
	c.fails("that you haven't compared, so nothing was sent", "status")
	c.fails("not connected, and nothing was sent", "login", "attic", "--yes")
	if p.keys != 0 || c.file() != before {
		t.Errorf("the key went out %d times, and the file is\n%s", p.keys, c.file())
	}
	if _, err := run(t, "y\n", c.env, "login", "attic"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(c.file(), `"certificate"`) {
		t.Error("still has the old certificate:", c.file())
	}
	c.ldh("status")
}

// The same with a phone whose new certificate this computer doesn't trust.
func TestStrictLoginWithOwnCertificate(t *testing.T) {
	p := newPhoneWith(t, httptest.NewTLSServer)
	c := newComputer(t)
	c.ldh("login", "attic", p.URL, "--certificate", fingerprintOf(p))
	before := strings.Replace(c.file(), fingerprintOf(p), strings.Repeat("AB:", 31)+"AB", 1)
	if err := os.WriteFile(c.env["config"], []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	c.fails("not connected, and nothing was sent", "login", "attic", "--yes")
	if _, err := run(t, "y\n", c.env, "login", "attic"); err != nil {
		t.Fatal(err)
	}
	contains(t, c.file(), fingerprintOf(p))
}

func TestStrictNeedsHTTPS(t *testing.T) {
	p := newPhone(t)
	fingerprint := strings.Repeat("AB", 32)
	c := newComputer(t)
	c.fails("only works with an https address", "login", "attic", p.URL, "--certificate", fingerprint)
	_, err := run(t, "", map[string]string{"LDH_URL": p.URL, "LDH_KEY": "good", "LDH_CERTIFICATE": fingerprint}, "status")
	wantError(t, err, "only works with an https address")
	if p.keys != 0 {
		t.Errorf("the key went out %d times", p.keys)
	}
}

func TestAddressWithoutScheme(t *testing.T) {
	for address, want := range map[string]string{
		"192.168.1.50:8089": "http://192.168.1.50:8089", "192.168.1.50:8489": "https://192.168.1.50:8489",
		"localhost:8443": "https://localhost:8443", "phone.example.com": "https://phone.example.com", "[::1]:8489": "https://[::1]:8489",
	} {
		c, err := newClient(login{Address: address})
		if err != nil {
			t.Fatal(err)
		}
		if got := c.address.String(); got != want {
			t.Errorf("%s: got %s", address, got)
		}
	}
}

func TestGitServers(t *testing.T) {
	p := newPhone(t)
	_, err := p.ldh("git-servers")
	wantError(t, err, "needs a newer version")
	list := strings.Replace(statusJSON, `"sites":[`, `"gitServers":[{"id":"s1","name":"Home","address":"ssh://git@git.example.com","host":"git.example.com",
"login":"ssh-key","publicKey":"ssh-ed25519 AAAA phone","ready":true,"sites":["main"]},{"id":"s2","name":"Lab","address":"https://gitlab.com","host":"gitlab.com",
"login":"password","publicKey":null,"ready":false,"sites":[]}],"sites":[`, 1)
	p.answers["GET status"] = []string{list}
	out, err := p.ldh("git-servers")
	if err != nil {
		t.Fatal(err)
	}
	contains(t, out, "login       SSH key", "used by     me/blog", "public key  ssh-ed25519 AAAA phone", "it isn't on the phone")
	if out, err = p.ldh("--json", "git-servers"); err != nil || !strings.HasPrefix(out, `[{"id":"s1"`) {
		t.Fatal(out, err)
	}

	p.answers["PATCH sites/main"] = []string{strings.Replace(siteJSON, `"port":8090,`, `"port":8090,"gitServer":"s1","branch":"pages",`, 1)}
	if out, err = p.ldh("set", "blog", "git-server=home", "branch=on"); err != nil {
		t.Fatal(err)
	}
	contains(t, out, "branch             pages", "git-server         Home")
	if _, err = p.ldh("set", "blog", "git-server=none"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`PATCH sites/main {"branch":"on","gitServer":"home"}`, `PATCH sites/main {"gitServer":null}`} {
		if !slices.Contains(p.requests, want) {
			t.Errorf("sent %q", p.requests)
		}
	}
}

func TestCertificates(t *testing.T) {
	p := newPhone(t)
	_, err := p.ldh("certificates")
	wantError(t, err, "needs a newer version")
	withList := func(list string) string {
		return strings.Replace(statusJSON, `"sites":[`, `"certificates":`+list+`,"sites":[`, 1)
	}
	p.answers["GET status"] = []string{withList("[]")}
	out, err := p.ldh("certificates")
	if err != nil {
		t.Fatal(err)
	}
	contains(t, out, "No certificates yet")

	list := withList(`[{"id":"c1","name":"*.home.example.com","kind":"pem","names":["*.home.example.com"],"expiresAt":1798761600000,
"fingerprint":"AB:CD","sites":["main"],"admin":true},{"id":"c2","name":"Old","kind":"pem","names":[],"expiresAt":null,"fingerprint":null,"sites":[],"admin":false}]`)
	p.answers["GET status"] = []string{list}
	if out, err = p.ldh("certificates"); err != nil {
		t.Fatal(err)
	}
	contains(t, out, "valid for    *.home.example.com", "expires      20", "used by      me/blog, the admin page", "fingerprint  AB:CD", "used by      nothing", "can't be read")

	// The website shows the name of its certificate, and not the ID.
	secure := strings.Replace(siteJSON, `"port":8090,`, `"port":8090,"https":true,"httpsPort":8490,"certificate":"c1","allowUnsigned":true,"program":{"state":"running","runner":1,"signer":null},`, 1)
	p.answers["PATCH sites/main"] = []string{secure}
	if out, err = p.ldh("set", "blog", "https=on", "https-port=8490", "certificate=on", "allow-unsigned=yes"); err != nil {
		t.Fatal(err)
	}
	if want := `PATCH sites/main {"allowUnsigned":true,"certificate":"on","https":true,"httpsPort":8490}`; !slices.Contains(p.requests, want) {
		t.Errorf("sent %q", p.requests)
	}
	contains(t, out, "https              true", "https-port         8490", "certificate        *.home.example.com", "allow-unsigned     true", "signed with        nothing")
}

// nasty clears the screen, starts a new line and turns the text around. As JSON, and what is left of it.
const (
	nasty = `\u001b[2J\u009b1m\r\n\u202e\u2066\u200e\u200f\u061c`
	tamed = "[2J1m "
)

// wantTame fails if a terminal could take a part of the text for a command.
func wantTame(t *testing.T, what, text string) {
	t.Helper()
	for _, r := range text {
		if r != '\n' && hidden(r) {
			t.Errorf("%s has %U in it: %q", what, r, text)
			return
		}
	}
}

func TestPrintable(t *testing.T) {
	const all = "a\x00\x1b[31m\t\r\x7f\u0085\u009b\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f\u061c\nü ☎"
	if got := printable(all); got != "a[31m\nü ☎" {
		t.Errorf("printable: %q", got)
	}
	if got := oneLine(all + "\r\nb"); got != "a[31m ü ☎ b" {
		t.Errorf("oneLine: %q", got)
	}
	// A terminal could also read a part of a letter as a command.
	wantTame(t, "a broken letter", printable("\x9b2J"))
	for _, r := range "\u200e\u200f\u061c" {
		if checkName("a"+string(r)) == nil {
			t.Errorf("%U is fine in a name", r)
		}
	}
}

// TestTamesTheTerminal has something nasty in each text of the phone.
func TestTamesTheTerminal(t *testing.T) {
	p := newPhone(t)
	text := func(name string) string { return `"` + name + nasty + `"` }
	bad := `{"id":"main","name":` + text("blog") + `,"repo":` + text("me/blog") + `,"port":8090,"updates":` + text("ask") + `,"live":` + text("v2") + `,
"available":` + text("v3") + `,"versions":[{"id":"v2-b","tag":` + text("v2") + `,"repo":` + text("me/old") + `,"installedAt":2000,"live":true,"warning":` + text("careful") + `},
{"id":"v1-a","tag":` + text("v1") + `,"repo":"me/blog","installedAt":1000,"live":false}],"addresses":[{"kind":"domain","url":` + text("https://blog.example.com") + `}],
"activity":"idle","checkedAt":1,"problems":[` + text("refused") + `],"certificate":"c1","gitServer":"s1","branch":` + text("pages") + `,"allowUnsigned":true,
"program":{"state":` + text("running") + `,"runner":1,"signer":` + text("abcd") + `},"appSettings":{"version":` + text("v3") + `,"waiting":true,"settings":[
{"name":"LOOK","label":` + text("Colors") + `,"type":"choice","choices":[` + text("light") + `],"value":` + text("dark") + `},
{"name":` + text("ODD") + `,"label":"","type":"text"},{"name":"KEY","label":` + text("Password") + `,"type":"text","secret":true}]}}`
	status := `{"app":{"version":` + text("1.0.0") + `,"update":{"available":` + text("v1.1.0") + `,"activity":"idle","problem":null,"checkedAt":1}},
"phone":{"model":` + text("Pixel") + `,"android":` + text("16") + `},"domain":{"state":` + text("problem") + `,"problem":` + text("Waiting") + `},
"certificates":[{"id":"c1","name":` + text("home") + `,"names":[` + text("*.example.com") + `],"fingerprint":` + text("AB:CD") + `,"sites":["main"]}],
"gitServers":[{"id":"s1","name":` + text("Lab") + `,"address":` + text("https://git.example.com") + `,"login":` + text("magic") + `,"publicKey":` + text("ssh-ed25519") + `,"ready":true,"sites":["main"]}],
"usage":{"parts":[{"kind":"site","site":"main"}]},"sites":[` + bad + `]}`
	numbers := `{"total":{},"sites":[{"id":"main","name":` + text("blog") + `,"total":{}}],"pages":[{"name":` + text("/a") + `,"count":7}],"missing":[{"name":` + text("/gone") + `,"count":2}],
"referrers":[{"name":` + text("news") + `,"count":5}],"countries":[{"name":` + text("PH") + `,"count":5}]}`
	entries := `{"entries":[{"n":7,"time":1000,"request":{"method":` + text("GET") + `,"path":` + text("/a") + `,"status":404,"country":` + text("PH") + `}},
{"n":6,"time":900,"text":` + text("installed") + `}],"more":false}`
	for request, answer := range map[string]string{
		"GET status": status, "GET sites": "[" + bad + "]", "PATCH sites/main/app-settings": bad, "GET stats?range=24h": numbers, "GET sites/main/stats?range=24h": numbers,
		"GET log?limit=50": entries, "PATCH settings": `{"appUpdates":` + text("off") + `}`, "POST sites/main/versions/v2-b/activate": bad,
		"POST sites/main/install": bad, "POST app/check": "{}",
	} {
		p.answers[request] = []string{answer}
	}

	// ldh returns what is on the screen: the output, the messages and questions, and the error.
	var prompts []string
	ldh := func(args ...string) (string, error) {
		var out, messages bytes.Buffer
		prompts = nil
		a := &app{in: strings.NewReader("n\n"), out: &out, err: &messages, config: filepath.Join(t.TempDir(), "login.json"),
			env: func(name string) string { return map[string]string{"LDH_URL": p.URL, "LDH_KEY": "good"}[name] }}
		a.secret = func(prompt string) (string, error) { prompts = append(prompts, prompt); return "hush", nil }
		err := a.run(args)
		screen := out.String() + messages.String()
		if err != nil {
			screen += err.Error()
		}
		return screen, err
	}
	for command, want := range map[string][]string{
		"status": {"Pixel" + tamed, "Android 16" + tamed, "LazyDroidHost 1.0.0" + tamed, "v1.1.0" + tamed, "Your own domain: problem" + tamed, "Waiting" + tamed,
			"me/blog" + tamed, "https://blog.example.com" + tamed, "blog" + tamed + ": refused" + tamed, "blog" + tamed + ": careful" + tamed, "v3" + tamed + " is ready"},
		"show main": {"ask" + tamed, "pages" + tamed, "Lab" + tamed, "home" + tamed, "running" + tamed, "abcd" + tamed, "v2" + tamed + " of me/old" + tamed, "v1" + tamed + " of me/blog, installed",
			"https://blog.example.com" + tamed, "refused" + tamed},
		"certificates":               {"home" + tamed, "*.example.com" + tamed, "me/blog" + tamed, "AB:CD" + tamed},
		"git-servers":                {"Lab" + tamed, "https://git.example.com" + tamed, "magic" + tamed, "ssh-ed25519" + tamed},
		"app-settings main":          {"ODD" + tamed, "dark" + tamed, "Colors" + tamed + " [light" + tamed + "]", "v3" + tamed + " goes live"},
		"app-settings main look=x":   {"Saved.", "dark" + tamed},
		"stats":                      {"blog" + tamed, "news" + tamed, "PH" + tamed, "Right now"},
		"stats main":                 {"me/blog" + tamed + ", the last", "/a" + tamed, "/gone" + tamed},
		"logs":                       {"404  GET" + tamed + " /a" + tamed, "PH" + tamed, "installed[2J1m\n"},
		"settings app-updates=off":   {"off" + tamed},
		"rollback main v2-b":         {"blog" + tamed + " is at v2" + tamed},
		"remove main":                {"Remove me/blog" + tamed + " from", "[y/N]"},
		"clear-log main":             {"Delete the log of me/blog" + tamed},
		"clear-stats main":           {"Delete the statistics of me/blog" + tamed},
		"rollback main v9":           {"that version of blog" + tamed},
		"start":                      {"LazyDroidHost 1.0.0" + tamed + " on"},
		"app-settings main KEY=open": {"KEY is secret"},
	} {
		screen, _ := ldh(strings.Fields(command)...)
		wantTame(t, "ldh "+command, screen)
		contains(t, screen, want...)
	}

	// The question for a secret, right before somebody types it.
	screen, err := ldh("app-settings", "main", "key")
	if err != nil || !slices.Equal(prompts, []string{"Password" + tamed + ": "}) {
		t.Errorf("asked %q: %v", prompts, err)
	}
	wantTame(t, "after the secret", screen)

	// What an installation says on its way, and what it fails with.
	busy := strings.Replace(bad, `"activity":"idle"`, `"activity":`+text("downloading"), 1)
	done := strings.NewReplacer(`"checkedAt":1`, `"checkedAt":2`, `"problems":[`+text("refused")+`]`, `"problems":[]`)
	p.answers["GET sites/main"] = []string{busy, done.Replace(bad)}
	screen, err = ldh("install", "main")
	if err != nil {
		t.Error(err)
	}
	wantTame(t, "ldh install", screen)
	contains(t, screen, "Downloading"+tamed+"...", "v3"+tamed+" of blog"+tamed+" is ready", "https://blog.example.com"+tamed)
	p.answers["GET sites/main"] = []string{strings.Replace(done.Replace(bad), `"available":`+text("v3"), `"available":null`, 1)}
	screen, _ = ldh("install", "main")
	wantTame(t, "ldh install without a new version", screen)
	contains(t, screen, "blog"+tamed+" is at v2"+tamed)
	p.answers["GET sites/main"] = []string{strings.Replace(bad, `"checkedAt":1`, `"checkedAt":2`, 1)}
	screen, err = ldh("install", "main")
	wantError(t, err, "refused"+tamed)
	wantTame(t, "a failed ldh install", screen)

	// An error of the app, and one of its update.
	wantTame(t, "an error", (&apiError{"no\x1b[2J\n\u202eentry"}).Error())
	p.answers["GET status"] = []string{status, strings.Replace(status, `"problem":null`, `"problem":`+text("no space"), 1)}
	_, err = ldh("update")
	wantError(t, err, "no space"+tamed)
	wantTame(t, "a failed ldh update", err.Error())

	// An update that works, with the versions before and after.
	p.answers["POST app/install"] = []string{"{}"}
	checked := strings.Replace(status, `"checkedAt":1}}`, `"checkedAt":2}}`, 1)
	p.answers["GET status"] = []string{status, checked, strings.Replace(checked, "1.0.0", "1.1.0", 1)}
	screen, err = ldh("update")
	if err != nil {
		t.Error(err)
	}
	wantTame(t, "ldh update", screen)
	contains(t, screen, "from 1.0.0"+tamed+" to v1.1.0"+tamed, "LazyDroidHost 1.1.0"+tamed+" is running")
	p.answers["GET status"] = []string{status, strings.Replace(checked, `"available":`+text("v1.1.0"), `"available":null`, 1)}
	screen, _ = ldh("update")
	wantTame(t, "ldh update without a new version", screen)
	contains(t, screen, "1.0.0"+tamed+" is the newest version")

	// The first thing that a phone says.
	out, err := run(t, "", map[string]string{"secret": "good"}, "login", p.URL)
	if err != nil {
		t.Error(err)
	}
	wantTame(t, "ldh login", out)
	contains(t, out, "Connected to Pixel"+tamed+", with LazyDroidHost 1.0.0"+tamed)
}

func TestTamesTheAnswerThatSaysNo(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"error":"refused`+nasty+`"}`)
	}))
	defer s.Close()
	_, err := run(t, "", map[string]string{"LDH_URL": s.URL, "LDH_KEY": "good"}, "status")
	wantError(t, err, "refused"+tamed)
	wantTame(t, "the error", err.Error())
}

// Programs read this, and need each text as it is.
func TestJSONStaysAsItIs(t *testing.T) {
	p := newPhone(t)
	// Not only escaped, but also as the character itself.
	odd := strings.Replace(siteJSON, `"problems":[]`, `"problems":["`+nasty+"\u202e"+`"]`, 1)
	entry := `{"n":1,"time":1,"text":"` + nasty + "\u202e" + `"}`
	p.answers["GET status"] = []string{strings.Replace(statusJSON, siteJSON, odd, 1)}
	p.answers["GET sites"], p.answers["GET sites/main"] = []string{"[" + odd + "]"}, []string{odd}
	p.answers["GET log?limit=50"] = []string{`{"entries":[` + entry + `],"more":false}`}
	for command, want := range map[string]string{"status": p.answers["GET status"][0], "show main": odd, "logs": entry} {
		out, err := p.ldh(append(strings.Fields(command), "--json")...)
		if err != nil || strings.TrimSpace(out) != want {
			t.Errorf("ldh %s --json: %v\n%q", command, err, out)
		}
	}
}
