package main

import (
	"archive/zip"
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"debug/elf"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// program is the smallest file that looks like a program.
func program(kind elf.Type, machine elf.Machine, interpreter string, align uint64) []byte {
	var out bytes.Buffer
	text := append([]byte(interpreter), 0)
	header := elf.Header64{Type: uint16(kind), Machine: uint16(machine), Version: 1, Phoff: 64, Ehsize: 64, Phentsize: 56, Phnum: 2, Shentsize: 64}
	copy(header.Ident[:], "\x7fELF\x02\x01\x01")
	binary.Write(&out, binary.LittleEndian, header)
	binary.Write(&out, binary.LittleEndian, elf.Prog64{Type: uint32(elf.PT_INTERP), Off: 176, Filesz: uint64(len(text)), Memsz: uint64(len(text)), Align: 1})
	binary.Write(&out, binary.LittleEndian, elf.Prog64{Type: uint32(elf.PT_LOAD), Align: align})
	out.Write(text)
	return out.Bytes()
}

var good = program(elf.ET_DYN, elf.EM_AARCH64, "/system/bin/linker64", 16384)

func webApp(t *testing.T, manifest string, files map[string][]byte) string {
	folder := t.TempDir()
	if manifest != "" {
		files["ldh.json"] = []byte(manifest)
	}
	for name, content := range files {
		path := filepath.Join(folder, name)
		os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return folder
}

func TestPack(t *testing.T) {
	folder := webApp(t, `{"name":"Guestbook","program":"bin/server"}`, map[string][]byte{"bin/server": good, "web/style.css": []byte("a"), ".DS_Store": {1}})
	target := filepath.Join(t.TempDir(), "ldh-app.zip")
	out, err := run(t, "", nil, "pack", folder, target)
	if err != nil {
		t.Fatal(err)
	}
	contains(t, out, "3 files")
	first, _ := os.ReadFile(target)
	z, err := zip.OpenReader(target)
	if err != nil {
		t.Fatal(err)
	}
	names := ""
	for _, file := range z.File {
		names += file.Name + " "
	}
	z.Close() // Windows doesn't replace a file that is open.
	if names != "bin/server ldh.json web/style.css " {
		t.Error("wrong files:", names)
	}
	if _, err := run(t, "", nil, "pack", folder, target); err != nil {
		t.Fatal(err)
	}
	if second, _ := os.ReadFile(target); !bytes.Equal(first, second) {
		t.Error("the same files should make the same package")
	}
}

func TestPackFindsMistakes(t *testing.T) {
	const simple = `{"program":"server"}`
	for name, one := range map[string]struct {
		manifest string
		files    map[string][]byte
		want     string
	}{
		"no manifest":    {"", map[string][]byte{}, "no ldh.json"},
		"typing mistake": {`{"programm":"server"}`, map[string][]byte{"server": good}, "programm"},
		"no name":        {`{"program":"server","settings":[{}]}`, map[string][]byte{"server": good}, "isn't a name"},
		"taken name":     {`{"program":"server","settings":[{"name":"LD_PRELOAD"}]}`, map[string][]byte{"server": good}, "another meaning"},
		"twice":          {`{"program":"server","settings":[{"name":"A"},{"name":"A"}]}`, map[string][]byte{"server": good}, "twice"},
		"type":           {`{"program":"server","settings":[{"name":"A","type":"date"}]}`, map[string][]byte{"server": good}, "unknown type"},
		"choices":        {`{"program":"server","settings":[{"name":"A","type":"choice"}]}`, map[string][]byte{"server": good}, "choices"},
		"public secret":  {`{"program":"server","settings":[{"name":"A","secret":true,"default":"1234"}]}`, map[string][]byte{"server": good}, "everybody can read"},
		"wrong default":  {`{"program":"server","settings":[{"name":"A","type":"number","default":"ten"}]}`, map[string][]byte{"server": good}, "doesn't fit"},
		"health":         {`{"program":"server","health":"healthz"}`, map[string][]byte{"server": good}, "like /healthz"},
		"after the end":  {`{"program":"server"} {}`, map[string][]byte{"server": good}, "after the last }"},
		"capital letter": {`{"Program":"server"}`, map[string][]byte{"server": good}, `has to be written "program"`},
		"null":           {`{"program":"server","settings":[{"name":"A","label":null}]}`, map[string][]byte{"server": good}, "Leave it out"},
		"empty type":     {`{"program":"server","settings":[{"name":"A","type":""}]}`, map[string][]byte{"server": good}, "Leave it out for text"},
		"long default":   {`{"program":"server","settings":[{"name":"A","default":"` + strings.Repeat("a", 10_001) + `"}]}`, map[string][]byte{"server": good}, "too long"},
		"outside":        {`{"program":"../server"}`, map[string][]byte{}, "path in the folder"},
		"missing":        {simple, map[string][]byte{}, "no program at server"},
		"script":         {simple, map[string][]byte{"server": []byte("#!/bin/sh")}, "isn't built for Android"},
		"static Linux":   {simple, map[string][]byte{"server": program(elf.ET_EXEC, elf.EM_AARCH64, "", 65536)}, "isn't built for Android"},
		"usual Linux":    {simple, map[string][]byte{"server": program(elf.ET_DYN, elf.EM_AARCH64, "/lib/ld-linux-aarch64.so.1", 65536)}, "isn't built for Android"},
		"PC":             {simple, map[string][]byte{"server": program(elf.ET_DYN, elf.EM_X86_64, "/system/bin/linker64", 16384)}, "Phones need"},
		"wrong folder":   {`{"program":"{abi}/server"}`, map[string][]byte{"armeabi-v7a/server": good}, "another kind of processor"},
	} {
		t.Run(name, func(t *testing.T) {
			target := filepath.Join(t.TempDir(), "ldh-app.zip")
			_, err := run(t, "", nil, "pack", webApp(t, one.manifest, one.files), target)
			wantError(t, err, one.want)
			if _, err := os.Stat(target); err == nil {
				t.Error("there is a package anyway")
			}
		})
	}
	warnings, err := checkApp(webApp(t, simple, map[string][]byte{"server": program(elf.ET_DYN, elf.EM_AARCH64, "/system/bin/linker64", 4096)}))
	if err != nil {
		t.Fatal(err)
	}
	contains(t, strings.Join(warnings, "\n"), "16 KB")
}

func TestKeyAndSignature(t *testing.T) {
	dir := t.TempDir()
	key, file := filepath.Join(dir, "keys", "my.pem"), filepath.Join(dir, "ldh-app.zip")
	os.WriteFile(file, []byte("package"), 0o644)
	_, err := run(t, "", nil, "sign", file, "Me/App", "v1", "--key", key)
	wantError(t, err, "ldh new-key")
	made, err := run(t, "", nil, "new-key", "--key", key)
	if err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(key); runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Error("others can read the key:", info.Mode())
	}
	_, err = run(t, "", nil, "new-key", "--key", key)
	wantError(t, err, "already is a key")

	secret, _ := os.ReadFile(key)
	for _, env := range []map[string]string{nil, {"LDH_SIGNING_KEY": string(secret)}} {
		args := []string{"sign", file, "Me/App", "v1"}
		if env == nil {
			args = append(args, "--key", key)
		}
		out, err := run(t, "", env, args...)
		if err != nil {
			t.Fatal(err)
		}
		contains(t, out, "v1 of Me/App")
		if strings.Contains(out+made, strings.Split(string(secret), "\n")[1]) {
			t.Error("the key shows up on the screen")
		}
		var signed struct{ Key, Signature string }
		text, _ := os.ReadFile(file + ".sig")
		if err := json.Unmarshal(text, &signed); err != nil {
			t.Fatal(err)
		}
		public, _ := base64.StdEncoding.DecodeString(signed.Key)
		print := sha256.Sum256(public)
		contains(t, made, hex.EncodeToString(print[:]))
		contains(t, out, hex.EncodeToString(print[:]))
		parsed, err := x509.ParsePKIXPublicKey(public)
		if err != nil {
			t.Fatal(err)
		}
		// Written out, because the app has to work with the same text.
		sum := sha256.Sum256([]byte("LazyDroidHost web app 1\nme/app\nv1\n" + sha(t, file) + "\n"))
		signature, _ := base64.StdEncoding.DecodeString(signed.Signature)
		if !ecdsa.VerifyASN1(parsed.(*ecdsa.PublicKey), sum[:], signature) {
			t.Error("the signature doesn't fit")
		}
	}
	_, err = run(t, "", map[string]string{"LDH_SIGNING_KEY": "geheim"}, "sign", file, "me/app", "v1")
	wantError(t, err, "no key from ldh new-key")
	if strings.Contains(err.Error(), "geheim") {
		t.Error("the error has the key in it")
	}
	_, err = run(t, "", nil, "sign", file, "app", "v1", "--key", key)
	wantError(t, err, "owner/repo")
}

func sha(t *testing.T, file string) string {
	text, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(text)
	return hex.EncodeToString(sum[:])
}

func TestShowsTheProgram(t *testing.T) {
	p := newPhone(t)
	one := strings.Replace(siteJSON, `"problems":[]`, `"problems":[],"program":{"state":"running","runner":2,"canChooseRunner":false,"signer":"abcd"}`, 1)
	p.answers["GET sites"] = []string{"[" + one + "]"}
	out, err := p.ldh("show", "blog")
	if err != nil {
		t.Fatal(err)
	}
	contains(t, out, "running, in Runner 2", "abcd")

	p.answers["GET sites/main/output?limit=50"] = []string{`{"entries":[{"n":1,"time":1,"kind":"output","text":"listening"}],"more":false}`}
	if out, err = p.ldh("logs", "blog", "--output"); err != nil {
		t.Fatal(err)
	}
	contains(t, out, "listening")
	_, err = p.ldh("logs", "--output")
	wantError(t, err, "needs a website")
}

func TestPackKnowsSettings(t *testing.T) {
	folder := webApp(t, `{"program":"server","health":"/healthz","settings":[{"name":"PORT_OUT","label":"Port","type":"number","default":587},
		{"name":"OPEN","type":"switch","default":true},{"name":"LOOK","type":"choice","choices":["light","dark"],"default":"dark"},{"name":"KEY","generate":true},{"name":"MAIL","required":true}]}`,
		map[string][]byte{"server": good})
	out, err := run(t, "", nil, "pack", folder, filepath.Join(t.TempDir(), "ldh-app.zip"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "Note:") {
		t.Error("nothing is wrong with it:", out)
	}
}

func TestAppSettings(t *testing.T) {
	p := newPhone(t)
	_, err := p.ldh("app-settings", "blog")
	wantError(t, err, "no web app with settings")
	with := strings.Replace(siteJSON, `"problems":[]}`, `"problems":[],"appSettings":{"version":"v2","waiting":true,"settings":[
		{"name":"MAIL","label":"Your address","type":"text","choices":[],"required":true,"secret":false,"filled":false,"value":null},
		{"name":"LOOK","label":"Colors","type":"choice","choices":["light","dark"],"required":false,"secret":false,"filled":false,"value":"dark"},
		{"name":"KEY","label":"Key","type":"text","choices":[],"required":false,"secret":true,"filled":true,"value":null}]}}`, 1)
	p.answers["GET sites"] = []string{"[" + with + "]"}
	out, err := p.ldh("app-settings", "blog")
	if err != nil {
		t.Fatal(err)
	}
	contains(t, out, "MAIL  (needed)", "LOOK  dark", "[light, dark]", "KEY   (secret, saved)")

	_, err = p.ldh("app-settings", "blog", "KEY=visible")
	wantError(t, err, "KEY is secret")
	_, err = p.ldh("app-settings", "blog", "OTHER=1")
	wantError(t, err, "no setting")
	_, err = p.ldh("app-settings", "blog", "MAIL")
	wantError(t, err, "needs a value")
	if len(p.requests) != 0 {
		t.Errorf("sent %q", p.requests)
	}
	p.answers["PATCH sites/main/app-settings"] = []string{with}
	env := map[string]string{"LDH_URL": p.URL, "LDH_KEY": "good", "secret": "hidden"}
	if out, err = run(t, "", env, "app-settings", "blog", "mail=me@example.com?a=b", "LOOK=", "key"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "hidden") {
		t.Error("shows a secret:", out)
	}
	if want := `PATCH sites/main/app-settings {"KEY":"hidden","LOOK":null,"MAIL":"me@example.com?a=b"}`; len(p.requests) != 1 || p.requests[0] != want {
		t.Errorf("sent %q", p.requests)
	}
}
