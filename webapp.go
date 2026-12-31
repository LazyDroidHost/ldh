package main

import (
	"archive/zip"
	"compress/flate"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"debug/buildinfo"
	"debug/elf"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf16"
)

// For people who make web apps: a package that the phone accepts, and a signature that proves where it comes from.
// docs/WEB-APPS.md in the app's repository has the rules. None of this needs a phone.

const manifestName = "ldh.json"

type manifest struct {
	Name    string `json:"name"`
	Program string `json:"program"`
	// A page that says if all is well. A new version has to answer there before it stays.
	Health   string            `json:"health"`
	Settings []manifestSetting `json:"settings"`
}

// manifestSetting is something that the user fills in. The program gets it as an environment variable.
type manifestSetting struct {
	Name     string   `json:"name"`
	Label    string   `json:"label"`
	Help     string   `json:"help"`
	Type     string   `json:"type"`
	Choices  []string `json:"choices"`
	Default  any      `json:"default"`
	Required bool     `json:"required"`
	Secret   bool     `json:"secret"`
	Generate bool     `json:"generate"`
}

var (
	settingName  = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	takenName    = regexp.MustCompile(`^(PORT|HOST|HOME|TMPDIR|TZ|PATH|LDH_.*|LD_.*|ANDROID_.*)$`)
	numberText   = regexp.MustCompile(`^-?[0-9]+(\.[0-9]+)?$`)
	healthPath   = regexp.MustCompile(`^/[!-~]{0,200}$`)
	settingTypes = []string{"text", "number", "switch", "choice"}
)

// check says what the phone would refuse. The same rules are in ProgramSettings.kt in the app.
func (s manifestSetting) check() error {
	kind := s.Type
	if kind == "" {
		kind = "text" // Not in the file. An empty one is refused before this.
	}
	switch {
	case !settingName.MatchString(s.Name):
		return fmt.Errorf("%q isn't a name like SMTP_HOST", s.Name)
	case takenName.MatchString(s.Name):
		return fmt.Errorf("%s has another meaning already", s.Name)
	case !slices.Contains(settingTypes, kind):
		return fmt.Errorf("%s has the unknown type %q. There are %s", s.Name, s.Type, strings.Join(settingTypes, ", "))
	case (kind == "choice") != (len(s.Choices) > 0) || slices.Contains(s.Choices, ""):
		return fmt.Errorf("%s needs \"choices\" if, and only if, its type is \"choice\"", s.Name)
	case (s.Secret || s.Generate) && kind != "text":
		return fmt.Errorf("%s is secret, so its type has to be text", s.Name)
	case (s.Secret || s.Generate) && s.Default != nil:
		return fmt.Errorf("%s is secret, so it can't have a default that everybody can read", s.Name)
	case s.Default == nil:
		return nil
	}
	var text string
	switch value := s.Default.(type) {
	case string, bool, json.Number:
		text = fmt.Sprint(value)
	default:
		return fmt.Errorf("the default of %s has to be text, a number, true or false", s.Name)
	}
	if len(utf16.Encode([]rune(text))) > 10_000 || strings.ContainsRune(text, 0) {
		return fmt.Errorf("the default of %s is too long, or has a character that can't be used", s.Name)
	}
	if text != "" && ((kind == "number" && !numberText.MatchString(text)) || (kind == "switch" && text != "true" && text != "false") ||
		(kind == "choice" && !slices.Contains(s.Choices, text))) {
		return fmt.Errorf("the default of %s doesn't fit its type", s.Name)
	}
	return nil
}

var machines = map[string]elf.Machine{"arm64-v8a": elf.EM_AARCH64, "armeabi-v7a": elf.EM_ARM}

func (a *app) pack(words []string) error {
	folder, target := words[0], "ldh-app.zip"
	if len(words) == 2 {
		target = words[1]
	}
	warnings, err := checkApp(folder)
	if err != nil {
		return err
	}
	for _, warning := range warnings {
		fmt.Fprintln(a.err, "Note:", warning)
	}
	// Beside the target, so half a package never looks like a whole one.
	temp, err := createPackage(filepath.Dir(target))
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	count, err := writeZip(temp, folder, target)
	if err = errors.Join(err, temp.Close()); err != nil {
		return err
	}
	if err := os.Rename(temp.Name(), target); err != nil {
		return err
	}
	info, err := os.Stat(target)
	if err != nil {
		return err
	}
	bytes := info.Size()
	fmt.Fprintf(a.out, "%s has %d files, %s.\n", target, count, size(&bytes))
	return nil
}

// createPackage makes an empty file with a new name. Unlike with os.CreateTemp, the user's umask says who can read it.
func createPackage(folder string) (*os.File, error) {
	for tries := 1; ; tries++ {
		random := make([]byte, 8)
		if _, err := rand.Read(random); err != nil {
			return nil, err
		}
		file, err := os.OpenFile(filepath.Join(folder, ".ldh-app-"+hex.EncodeToString(random)), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o666)
		if !errors.Is(err, os.ErrExist) || tries == 100 {
			return file, err
		}
	}
}

// checkApp finds what the phone would refuse, before there is a release.
func checkApp(folder string) (warnings []string, err error) {
	text, err := os.ReadFile(filepath.Join(folder, manifestName))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("there is no %s in %s", manifestName, folder)
	} else if err != nil {
		return nil, err
	}
	var m manifest
	decoder := json.NewDecoder(strings.NewReader(string(text)))
	decoder.UseNumber()
	decoder.DisallowUnknownFields() // Most likely a typing mistake. The phone would ignore it.
	if err := decoder.Decode(&m); err != nil {
		return nil, fmt.Errorf("%s: %w", manifestName, err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, fmt.Errorf("%s: there is something after the last }", manifestName)
	}
	if err := checkFields(text); err != nil {
		return nil, fmt.Errorf("%s: %w", manifestName, err)
	}
	if len(m.Settings) > 50 {
		return nil, fmt.Errorf("%s: more than 50 settings", manifestName)
	}
	names := map[string]bool{}
	for _, setting := range m.Settings {
		if err := setting.check(); err != nil {
			return nil, fmt.Errorf("%s: %w", manifestName, err)
		}
		if names[setting.Name] {
			return nil, fmt.Errorf("%s: %s is there twice", manifestName, setting.Name)
		}
		names[setting.Name] = true
	}
	if m.Health != "" && !healthPath.MatchString(m.Health) {
		return nil, fmt.Errorf("%s: \"health\" has to be a path, like /healthz", manifestName)
	}
	if m.Health == "" {
		warnings = append(warnings, "Without \"health\" in "+manifestName+", phones can't tell if a new version really works. They only see if it runs.")
	}
	if !inPackage(m.Program) {
		return nil, fmt.Errorf("%s: \"program\" has to be a path in the folder, like bin/server", manifestName)
	}
	found := 0
	for abi, machine := range machines {
		path := filepath.Join(folder, strings.ReplaceAll(m.Program, "{abi}", abi))
		if _, err := os.Stat(path); err != nil {
			continue
		}
		more, kind, err := checkProgram(path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", oneLine(path), err)
		}
		if strings.Contains(m.Program, "{abi}") && kind != machine {
			return nil, fmt.Errorf("%s is for another kind of processor than its folder says", oneLine(path))
		}
		if !strings.Contains(m.Program, "{abi}") && found > 0 {
			continue
		}
		found++
		warnings = append(warnings, more...)
		if kind == elf.EM_ARM && !strings.Contains(m.Program, "{abi}") {
			warnings = append(warnings, "Almost all phones need a program for arm64-v8a. This one is only for armeabi-v7a.")
		}
	}
	if found == 0 {
		return nil, fmt.Errorf("there is no program at %s", oneLine(strings.ReplaceAll(m.Program, "{abi}", "arm64-v8a")))
	}
	return warnings, nil
}

// checkFields finds what Go reads generously and the phone doesn't: capital letters in names, null, and empty text instead of nothing.
func checkFields(text []byte) error {
	var top map[string]any
	if err := json.Unmarshal(text, &top); err != nil {
		return err
	}
	if err := checkNames(top, []string{"program", "name", "settings", "health"}, []string{"name", "health"}); err != nil {
		return err
	}
	if top["health"] == "" {
		return errors.New("\"health\" is empty. Leave it out, or give a path like /healthz")
	}
	list, _ := top["settings"].([]any)
	for i, one := range list {
		fields, ok := one.(map[string]any)
		if !ok {
			return fmt.Errorf("setting %d is empty", i+1)
		}
		err := checkNames(fields, []string{"name", "label", "help", "type", "choices", "default", "required", "secret", "generate"}, []string{"help", "default"})
		if err == nil && fields["type"] == "" {
			err = errors.New("\"type\" is empty. Leave it out for text")
		}
		if err != nil {
			return fmt.Errorf("setting %d: %w", i+1, err)
		}
	}
	return nil
}

// checkNames allows only these names, and null only for some of them.
func checkNames(fields map[string]any, names, empty []string) error {
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		if !slices.Contains(names, name) {
			return fmt.Errorf("%q has to be written %q", name, strings.ToLower(name))
		}
		if fields[name] == nil && !slices.Contains(empty, name) {
			return fmt.Errorf("%q can't be null. Leave it out instead", name)
		}
	}
	return nil
}

// inPackage says if a phone finds something at path. It takes the path as it is, so even ./server is refused.
func inPackage(path string) bool {
	for _, part := range strings.Split(path, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return filepath.IsLocal(path) && !strings.Contains(path, `\`)
}

const notAndroid = "it isn't built for Android. For Go: CGO_ENABLED=1 GOOS=android GOARCH=arm64, with the Android NDK. For Rust: --target aarch64-linux-android"

func checkProgram(path string) (warnings []string, kind elf.Machine, err error) {
	file, err := elf.Open(path)
	if err != nil {
		return nil, 0, errors.New(notAndroid)
	}
	defer file.Close()
	interpreter := ""
	for _, part := range file.Progs {
		if part.Type == elf.PT_INTERP {
			text, _ := io.ReadAll(part.Open())
			interpreter = strings.TrimRight(string(text), "\x00")
		}
	}
	if file.Type != elf.ET_DYN || !strings.HasPrefix(interpreter, "/system/bin/linker") {
		return nil, 0, errors.New(notAndroid)
	}
	if file.Machine != elf.EM_AARCH64 && file.Machine != elf.EM_ARM {
		return nil, 0, fmt.Errorf("it's for %s. Phones need arm64-v8a or armeabi-v7a", file.Machine)
	}
	if info, err := buildinfo.ReadFile(path); err == nil {
		for _, setting := range info.Settings {
			if setting.Key == "CGO_ENABLED" && setting.Value == "0" {
				warnings = append(warnings, "This Go program is built with CGO_ENABLED=0. On Android, it can't look up names like github.com.")
			}
		}
	}
	for _, part := range file.Progs {
		if part.Type == elf.PT_LOAD && file.Machine == elf.EM_AARCH64 && part.Align < 16384 {
			warnings = append(warnings, "Some newer phones can't start this program, because it isn't aligned for memory pages of 16 KB. A current Android NDK does that.")
			break
		}
	}
	return warnings, file.Machine, nil
}

var (
	secretFolders = []string{".ssh", ".gnupg", ".aws"}
	secretFiles   = []string{".env", "login.json", ".npmrc", ".netrc", ".pypirc", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "signing-key.pem"}
	secretEndings = []string{".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"}
	// These only show what belongs in an .env file.
	harmlessFiles = []string{".env.example", ".env.sample", ".env.template"}
)

// looksSecret goes by the name only. Everybody can download a release, so it's better to stop once too often.
func looksSecret(entry fs.DirEntry) bool {
	name := strings.ToLower(entry.Name())
	if entry.IsDir() {
		return slices.Contains(secretFolders, name)
	}
	return !slices.Contains(harmlessFiles, name) &&
		(slices.Contains(secretFiles, name) || strings.HasPrefix(name, ".env.") || slices.Contains(secretEndings, filepath.Ext(name)))
}

func writeZip(out io.Writer, folder, target string) (count int, err error) {
	z := zip.NewWriter(out)
	z.RegisterCompressor(zip.Deflate, func(w io.Writer) (io.WriteCloser, error) { return flate.NewWriter(w, flate.BestCompression) })
	skip, _ := filepath.Abs(target)
	err = filepath.WalkDir(folder, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || path == folder {
			return err
		}
		if entry.Name() == ".DS_Store" || entry.Name() == ".git" {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if full, _ := filepath.Abs(path); !entry.IsDir() && (full == skip || full == skip+".sig" || strings.HasPrefix(entry.Name(), ".ldh-app-")) {
			return nil
		}
		if looksSecret(entry) {
			return fmt.Errorf("%s looks like a secret or key, so ldh won't pack it into a release", oneLine(path))
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("%s is a link or something else that isn't a file", path)
		}
		name, err := filepath.Rel(folder, path)
		if err != nil {
			return err
		}
		// The same time everywhere, so the same files make the same package.
		header := &zip.FileHeader{Name: filepath.ToSlash(name), Method: zip.Deflate, Modified: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)}
		header.SetMode(0o644)
		w, err := z.CreateHeader(header)
		if err != nil {
			return err
		}
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		defer file.Close()
		count++
		_, err = io.Copy(w, file)
		return err
	})
	return count, errors.Join(err, z.Close())
}

// Signing

func (a *app) keyFile() (string, error) {
	if a.key != "" {
		return a.key, nil
	}
	config, err := a.configPath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(config), "signing-key.pem"), nil
}

func (a *app) newKey([]string) error {
	path, err := a.keyFile()
	if err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	// Never replaces one: phones only accept updates with the key that they know.
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("there already is a key in %s. For another one, choose a file with --key", path)
	} else if err != nil {
		return err
	}
	if err := errors.Join(pem.Encode(file, &pem.Block{Type: "PRIVATE KEY", Bytes: private}), file.Close()); err != nil {
		return err
	}
	_, print, err := public(key)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.out, "The key is in %s\nFingerprint: %s\n", path, print)
	fmt.Fprintln(a.err, "Keep a copy in a safe place, such as a password manager. Without it, phones refuse your next versions.\nWhoever has it can publish web apps in your name.")
	return nil
}

func (a *app) readKey() (*ecdsa.PrivateKey, error) {
	text, from := a.env("LDH_SIGNING_KEY"), "LDH_SIGNING_KEY"
	if text == "" || a.key != "" {
		var err error
		if from, err = a.keyFile(); err != nil {
			return nil, err
		}
		read, err := os.ReadFile(from)
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("there is no key in %s. Create one: ldh new-key", from)
		} else if err != nil {
			return nil, err
		}
		text = string(read)
	}
	// Errors never say what is in it.
	if block, _ := pem.Decode([]byte(text)); block != nil {
		if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			if key, ok := parsed.(*ecdsa.PrivateKey); ok && key.Curve == elliptic.P256() {
				return key, nil
			}
		}
	}
	return nil, fmt.Errorf("%s has no key from ldh new-key", from)
}

func public(key *ecdsa.PrivateKey) (encoded []byte, fingerprint string, err error) {
	encoded, err = x509.MarshalPKIXPublicKey(&key.PublicKey)
	sum := sha256.Sum256(encoded)
	return encoded, hex.EncodeToString(sum[:]), err
}

// On a git server, it can have more parts, such as the groups on GitLab.
var repoShape = regexp.MustCompile(`^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)+$`)

// message is what gets signed. ProgramSignature.kt in the app has the same.
func message(repo, tag, sum string) []byte {
	return []byte("LazyDroidHost web app 1\n" + strings.ToLower(repo) + "\n" + tag + "\n" + sum + "\n")
}

func (a *app) sign(words []string) error {
	path, repo, tag := words[0], words[1], words[2]
	if !repoShape.MatchString(repo) {
		return fmt.Errorf("%q isn't a repository like owner/repo", repo)
	}
	if host, rest, _ := strings.Cut(repo, "/"); strings.Contains(host, ".") && strings.Contains(rest, "/") {
		fmt.Fprintf(a.err, "If %s is the git server, leave it out: the phone expects %s.\n", host, rest)
	}
	if filepath.Base(path) != "ldh-app.zip" {
		return errors.New("the file has to be called ldh-app.zip, or phones don't find it")
	}
	key, err := a.readKey()
	if err != nil {
		return err
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return err
	}
	sum := sha256.Sum256(message(repo, tag, hex.EncodeToString(hash.Sum(nil))))
	signature, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		return err
	}
	encoded, print, err := public(key)
	if err != nil {
		return err
	}
	text, err := json.MarshalIndent(map[string]string{
		"key": base64.StdEncoding.EncodeToString(encoded), "signature": base64.StdEncoding.EncodeToString(signature),
	}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path+".sig", append(text, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(a.out, "%s.sig is for %s of %s.\nFingerprint: %s\n", path, tag, repo, print)
	return nil
}
