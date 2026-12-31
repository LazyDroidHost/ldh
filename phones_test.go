package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// computer is one with saved phones. Each command is a new run of the program.
type computer struct {
	t   *testing.T
	env map[string]string
}

func newComputer(t *testing.T) computer {
	return computer{t, map[string]string{"config": filepath.Join(t.TempDir(), "ldh", "login.json"), "secret": "good"}}
}

func (c computer) ldh(args ...string) string {
	c.t.Helper()
	out, err := run(c.t, "", c.env, args...)
	if err != nil {
		c.t.Fatalf("ldh %s: %v", strings.Join(args, " "), err)
	}
	return out
}

func (c computer) fails(text string, args ...string) {
	c.t.Helper()
	_, err := run(c.t, "", c.env, args...)
	wantError(c.t, err, text)
}

func (c computer) file() string {
	c.t.Helper()
	text, err := os.ReadFile(c.env["config"])
	if err != nil {
		c.t.Fatal(err)
	}
	return string(text)
}

// named is a phone whose model tells it apart from others.
func named(t *testing.T, model string) *phone {
	p := newPhone(t)
	p.answers["GET status"] = []string{strings.Replace(statusJSON, "Pixel", model, 1)}
	p.answers["DELETE sites/main"] = []string{""}
	return p
}

func host(p *phone) string { return strings.TrimPrefix(p.URL, "http://") }

func TestSeveralPhones(t *testing.T) {
	attic, office := named(t, "Fold"), named(t, "Tab")
	c := newComputer(t)
	contains(t, c.ldh("phones"), "No phones yet")
	c.fails("Start with ldh login", "use", "attic")
	c.fails("Start with ldh login", "--phone", "attic", "status")

	c.ldh("login", "attic", attic.URL)
	contains(t, c.ldh("login", "office", office.URL), "Connected to Tab", "Commands are now for office.")
	contains(t, c.ldh("status"), "office: Tab, Android 16")
	contains(t, c.ldh("--phone", "Attic", "status"), "attic: Fold")
	contains(t, c.ldh("status", "--phone=attic"), "attic: Fold")
	contains(t, c.ldh("status"), "office: Tab")
	contains(t, c.ldh("phones"), "PHONE   ADDRESS\nattic   "+attic.URL+"\noffice  "+office.URL+"  in use\n")

	contains(t, c.ldh("use", "attic"), "Commands are now for attic")
	contains(t, c.ldh("status"), "attic: Fold")
	out := c.ldh("phones", "--json")
	var list []struct {
		Name, Address string
		InUse         bool
	}
	if err := json.Unmarshal([]byte(out), &list); err != nil || len(list) != 2 || !list[0].InUse || list[1].InUse || list[1].Address != office.URL {
		t.Errorf("%v: %s", err, out)
	}
	if strings.Contains(out, "good") {
		t.Errorf("the key is in:\n%s", out)
	}

	c.fails(`no phone called "cellar"`, "use", "cellar")
	c.fails(`no phone called "cellar"`, "--phone", "cellar", "status")
	c.fails("the name is missing", "--phone", "", "status")
	c.fails(`no phone called ""`, "use", "")
	c.fails(`no phone called ""`, "logout", "")
	c.fails("doesn't go with", "--phone", "attic", "login", office.URL)
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(c.env["config"]); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("others can read the keys: %v, %v", info, err)
		}
	}
	if files, _ := os.ReadDir(filepath.Dir(c.env["config"])); len(files) != 1 {
		t.Errorf("left something behind: %v", files)
	}
}

func TestLoginFromBefore(t *testing.T) {
	old, office := named(t, "Fold"), named(t, "Tab")
	c := newComputer(t)
	os.MkdirAll(filepath.Dir(c.env["config"]), 0o700)
	before := `{"address":"` + old.URL + `","key":"good","accessId":"i","accessSecret":"s"}`
	if err := os.WriteFile(c.env["config"], []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	contains(t, c.ldh("status"), "Fold, Android 16")
	contains(t, c.ldh("phones"), host(old)+"  "+old.URL+"  in use")
	if c.file() != before {
		t.Error("only looking changed the file")
	}
	c.ldh("login", "office", office.URL)
	contains(t, c.ldh("--phone", host(old), "status"), "Fold")
	c.ldh("rename", host(old), "attic")
	c.ldh("use", "attic")
	contains(t, c.ldh("status"), "attic: Fold")

	// An older ldh reads these fields, and finds the phone in use there.
	var fields map[string]any
	if err := json.Unmarshal([]byte(c.file()), &fields); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"address": old.URL, "key": "good", "accessId": "i", "accessSecret": "s"} {
		if fields[name] != want {
			t.Errorf("%s: want %s, got %v", name, want, fields[name])
		}
	}
}

func TestLoginAgain(t *testing.T) {
	attic, office := named(t, "Fold"), named(t, "Tab")
	c := newComputer(t)
	// A phone without a name gets one, instead of being there twice.
	c.ldh("login", attic.URL)
	c.ldh("login", "attic", attic.URL)
	if out := c.ldh("phones"); strings.Count(out, attic.URL) != 1 || !strings.Contains(out, "attic") {
		t.Errorf("got:\n%s", out)
	}
	// Without a name, it keeps the one it has.
	c.ldh("login", "office", office.URL)
	c.ldh("login", attic.URL)
	contains(t, c.ldh("status"), "attic: Fold")
	// Its name is enough for a new key.
	contains(t, c.ldh("login", "office"), "Connected to Tab")
	contains(t, c.ldh("status"), "office: Tab")

	// Another phone under the same name.
	c.fails("Use --yes", "login", "attic", office.URL)
	contains(t, c.ldh("--phone", "attic", "status"), "Fold")
	c.ldh("login", "attic", office.URL, "--yes")
	contains(t, c.ldh("--phone", "attic", "status"), "Tab")

	// A wrong key changes nothing.
	before := c.file()
	c.env["secret"] = "bad"
	c.fails("The key is missing or wrong.", "login", "cellar", attic.URL)
	for _, name := range []string{"", "http://192.168.1.50:8089", " ", "a:1", "\x1b[2J", "a\u202eb", strings.Repeat("ä", 41)} {
		c.fails("can't be the name of a phone", "login", name, attic.URL)
	}
	if c.file() != before {
		t.Error("the file has changed")
	}
}

func TestFreeNames(t *testing.T) {
	fold, tab := named(t, "Fold"), named(t, "Tab")
	c := newComputer(t)
	c.ldh("login", " A8+ (local) ", fold.URL)
	c.ldh("login", "Büro: ☎ 2nd floor", tab.URL)
	contains(t, c.ldh("phones"), "A8+ (local)        "+fold.URL, "Büro: ☎ 2nd floor  "+tab.URL+"  in use")
	contains(t, c.ldh("use", "a8+ (LOCAL)"), "Commands are now for A8+ (local)")
	contains(t, c.ldh("status"), "A8+ (local): Fold")
	c.ldh("rename", "A8+ (local)", strings.Repeat("ä", 40))
	c.fails("another phone is already called", "rename", strings.Repeat("Ä", 40), "BÜRO: ☎ 2nd floor")
	for name, want := range map[string]string{"attic": "attic", "a.b_c-d": "a.b_c-d", "A8+": `"A8+"`, "a b": `"a b"`} {
		if got := quoted(name); got != want {
			t.Errorf("%s: got %s", name, got)
		}
	}
}

func TestLoginKeepsAccess(t *testing.T) {
	p := named(t, "Fold")
	c := newComputer(t)
	os.MkdirAll(filepath.Dir(c.env["config"]), 0o700)
	if err := os.WriteFile(c.env["config"], []byte(`{"name":"attic","address":"`+p.URL+`","key":"old","accessId":"i","accessSecret":"s"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c.ldh("login", "attic")
	contains(t, c.file(), `"accessId": "i"`, `"accessSecret": "s"`, `"key": "good"`)
}

func TestRename(t *testing.T) {
	c := newComputer(t)
	c.ldh("login", "attic", named(t, "Fold").URL)
	c.ldh("login", "office", named(t, "Tab").URL)
	c.fails("another phone is already called", "rename", "attic", "OFFICE")
	c.fails("can't be the name", "rename", "attic", "--", "-x")
	c.ldh("rename", "attic", "cellar")
	c.ldh("rename", "office", "Office")
	contains(t, c.ldh("status"), "Office: Tab")
	contains(t, c.ldh("--phone", "cellar", "status"), "cellar: Fold")
	c.fails("no phone called", "use", "attic")
}

func TestLogoutOfOnePhone(t *testing.T) {
	c := newComputer(t)
	contains(t, c.ldh("logout"), "no phone to forget")
	c.ldh("login", "a", named(t, "A").URL)
	c.ldh("login", "b", named(t, "B").URL)
	c.ldh("login", "c", named(t, "C").URL)
	c.ldh("login", "d", named(t, "D").URL)

	c.fails("only once", "logout", "a", "--phone", "b")
	contains(t, c.ldh("logout", "a"), "a is forgotten")
	contains(t, c.ldh("status"), "d: D")
	// Two are left, so nothing may guess which one is meant.
	contains(t, c.ldh("logout"), "d is forgotten", "ldh use <phone>")
	c.fails("choose a phone first", "status")
	c.fails("choose a phone first", "logout")
	contains(t, c.ldh("--phone", "b", "status"), "b: B")
	c.ldh("use", "b")
	contains(t, c.ldh("--phone", "b", "logout"), "b is forgotten", "Commands are now for c.")
	contains(t, c.ldh("status"), "c: C")
	c.ldh("logout")
	if _, err := os.Stat(c.env["config"]); err == nil {
		t.Error("the file with the keys is still there")
	}
}

func TestQuestionsNameThePhone(t *testing.T) {
	attic, office := named(t, "Fold"), named(t, "Tab")
	c := newComputer(t)
	c.ldh("login", "attic", attic.URL)
	c.ldh("login", "office", office.URL)
	backup := filepath.Join(t.TempDir(), "backup.json")
	if err := os.WriteFile(backup, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	ask := func(env map[string]string, args ...string) string {
		var asked bytes.Buffer
		a := &app{in: strings.NewReader("n\n"), out: &bytes.Buffer{}, err: &asked, config: c.env["config"], env: func(name string) string { return env[name] }}
		wantError(t, a.run(args), "nothing changed")
		return asked.String()
	}
	for want, args := range map[string][]string{
		"Remove me/blog from attic?":                      {"remove", "blog"},
		"Replace all websites and settings on attic with": {"restore", backup},
		"Delete the statistics of me/blog on attic?":      {"clear-stats", "blog"},
		"Delete the log of the app on attic?":             {"clear-log"},
	} {
		contains(t, ask(nil, append(args, "--phone", "attic")...), want)
	}
	env := map[string]string{"LDH_URL": office.URL, "LDH_KEY": "good"}
	contains(t, ask(env, "remove", "blog"), "Remove me/blog from "+host(office)+"?")
	contains(t, ask(nil, "login", "attic", office.URL), "Replace attic at "+attic.URL+" with the phone at "+office.URL+"?")

	c.ldh("remove", "blog", "--yes", "--phone", "attic")
	if len(attic.requests) != 1 || len(office.requests) != 0 {
		t.Errorf("sent %q and %q", attic.requests, office.requests)
	}
}

func TestVariablesComeFirst(t *testing.T) {
	c := newComputer(t)
	c.ldh("login", "attic", named(t, "Fold").URL)
	c.env["LDH_URL"], c.env["LDH_KEY"] = named(t, "Tab").URL, "good"
	contains(t, c.ldh("status"), "Tab, Android")
	c.fails("LDH_URL already says which phone", "--phone", "attic", "status")
}

func TestDamagedFile(t *testing.T) {
	c := newComputer(t)
	p := named(t, "Fold")
	c.ldh("login", "attic", p.URL)
	if err := os.WriteFile(c.env["config"], []byte(`{"key":"secret-key",`), 0o600); err != nil {
		t.Fatal(err)
	}
	// It may still have the keys of other phones, so a login doesn't replace it.
	for _, args := range [][]string{{"status"}, {"login", p.URL}, {"logout"}} {
		_, err := run(t, "", c.env, args...)
		wantError(t, err, "can't be read")
		if strings.Contains(err.Error(), "secret-key") {
			t.Errorf("the key is in %q", err)
		}
	}
}

// lost is a computer that doesn't say where settings belong, in an empty folder.
func lost(t *testing.T, env map[string]string, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	a := &app{in: strings.NewReader(""), out: &out, err: &out, env: func(name string) string { return env[name] },
		configDir: func() (string, error) { return "", errors.New("$HOME is not defined") }}
	a.secret = func(string) (string, error) { return "good", nil }
	err := a.run(args)
	return out.String(), err
}

func TestNoFolderForSettings(t *testing.T) {
	p := named(t, "Fold")
	t.Chdir(t.TempDir())
	nothingHere := func() {
		t.Helper()
		if _, err := os.Stat("ldh"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("there is an ldh in the current folder: %v", err)
		}
	}
	if err := os.WriteFile("ldh-app.zip", []byte("package"), 0o644); err != nil {
		t.Fatal(err)
	}

	// These don't need the folder.
	out, err := lost(t, map[string]string{"LDH_URL": p.URL, "LDH_KEY": "good"}, "status")
	if err != nil {
		t.Fatal(err)
	}
	contains(t, out, "Fold, Android 16")
	if _, err := lost(t, nil, "new-key", "--key", "my.pem"); err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile("my.pem")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lost(t, map[string]string{"LDH_SIGNING_KEY": string(key)}, "sign", "ldh-app.zip", "me/app", "v1"); err != nil {
		t.Error(err)
	}
	if _, err := lost(t, nil, "sign", "ldh-app.zip", "me/app", "v1", "--key", "my.pem"); err != nil {
		t.Error(err)
	}
	if _, err := lost(t, nil, "version"); err != nil {
		t.Error(err)
	}
	nothingHere()

	needIt := [][]string{{"status"}, {"phones"}, {"login", p.URL}, {"use", "attic"}, {"rename", "attic", "cellar"}, {"logout"}, {"new-key"},
		{"sign", "ldh-app.zip", "me/app", "v1"}}
	for _, args := range needIt {
		_, err := lost(t, nil, args...)
		wantError(t, err, "can't find the folder for settings: $HOME is not defined")
		nothingHere()
	}

	// Files of somebody else in the current folder don't count.
	if err := os.Mkdir("ldh", 0o700); err != nil {
		t.Fatal(err)
	}
	planted := []byte(`{"name":"attic","address":"` + p.URL + `","key":"good"}`)
	if err := errors.Join(os.WriteFile("ldh/login.json", planted, 0o600), os.WriteFile("ldh/signing-key.pem", key, 0o600)); err != nil {
		t.Fatal(err)
	}
	for _, args := range needIt {
		_, err := lost(t, nil, args...)
		wantError(t, err, "can't find the folder for settings")
	}
	if text, _ := os.ReadFile("ldh/login.json"); !bytes.Equal(text, planted) {
		t.Error("the file of somebody else has changed")
	}
}

func TestFolderForSettings(t *testing.T) {
	p, dir := named(t, "Fold"), t.TempDir()
	for _, args := range [][]string{{"login", p.URL}, {"status"}, {"new-key"}} {
		a := &app{in: strings.NewReader(""), out: &bytes.Buffer{}, err: &bytes.Buffer{}, env: func(string) string { return "" },
			configDir: func() (string, error) { return dir, nil }}
		a.secret = func(string) (string, error) { return "good", nil }
		if err := a.run(args); err != nil {
			t.Fatal(args, err)
		}
	}
	for _, name := range []string{"login.json", "signing-key.pem"} {
		if _, err := os.Stat(filepath.Join(dir, "ldh", name)); err != nil {
			t.Error(err)
		}
	}
}
