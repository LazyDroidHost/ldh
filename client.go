package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"
)

// login is what it takes to reach a phone.
type login struct {
	// Only if the user chose one. Everything else asks name().
	Name         string `json:"name,omitempty"`
	Address      string `json:"address"`
	Key          string `json:"key"`
	AccessID     string `json:"accessId,omitempty"`
	AccessSecret string `json:"accessSecret,omitempty"`
	// The SHA-256 fingerprint of a certificate that the user has compared with the phone.
	Certificate string `json:"certificate,omitempty"`
}

// name is what the user calls the phone, or else its address without http://.
func (l login) name() string {
	if l.Name != "" {
		return l.Name
	}
	if _, host, ok := strings.Cut(l.Address, "://"); ok {
		return host
	}
	return l.Address
}

func (l login) isCalled(name string) bool {
	return l.Address != "" && strings.EqualFold(l.name(), name)
}

// phones are the saved logins, in a file that only its owner can read.
type phones struct {
	// The phone in use, or an empty login if there is none. It's stored the way the only phone was, up to beta 19. So
	// an older file needs no conversion, and an older ldh still finds a phone in a newer file.
	login
	Others []login `json:"others,omitempty"`
}

// configPath is the file with the saved phones. Only commands that need it ask for it, so that the others also work on a
// computer without such a folder. There is no other place instead: in the current folder, the keys could end up in a
// repository, and somebody else's file there could be taken for the user's own.
func (a *app) configPath() (string, error) {
	if a.config != "" {
		return a.config, nil
	}
	find := a.configDir
	if find == nil {
		find = os.UserConfigDir
	}
	dir, err := find()
	if err != nil {
		return "", fmt.Errorf("can't find the folder for settings: %w", err)
	}
	return filepath.Join(dir, "ldh", "login.json"), nil
}

// savedPhones also returns the file that they are in.
func (a *app) savedPhones() (phones, string, error) {
	file, err := a.configPath()
	if err != nil {
		return phones{}, "", err
	}
	saved, err := readPhones(file)
	return saved, file, err
}

func readPhones(file string) (phones, error) {
	var p phones
	text, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return p, nil
	}
	if err == nil {
		err = json.Unmarshal(text, &p)
	}
	if err != nil {
		return p, fmt.Errorf("the saved phones in %s can't be read: %w", file, err)
	}
	return p, nil
}

func (p phones) write(file string) error {
	if len(p.all()) == 0 {
		if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	text, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	// First a new file, which only its owner can read. If something goes wrong, the old one with all keys is still there.
	temporary, err := os.CreateTemp(filepath.Dir(file), "login-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	_, err = temporary.Write(append(text, '\n'))
	if err := errors.Join(err, temporary.Close()); err != nil {
		return err
	}
	return os.Rename(temporary.Name(), file)
}

// all has the phone in use first.
func (p phones) all() []login {
	if p.Address == "" {
		return p.Others
	}
	return append([]login{p.login}, p.Others...)
}

var errNoPhone = errors.New("not connected to a phone yet. Start with ldh login <address>")

func (p phones) inUse() (login, error) {
	switch {
	case p.Address != "":
		return p.login, nil
	case len(p.Others) > 0:
		return login{}, errors.New("choose a phone first, with ldh use <phone>. ldh phones shows them")
	}
	return login{}, errNoPhone
}

// pick finds a phone by its name. An empty name never means the phone in use: it's most likely a mistake in a script.
func (p phones) pick(name string) (login, error) {
	for _, l := range p.all() {
		if l.isCalled(name) {
			return l, nil
		}
	}
	if len(p.all()) == 0 {
		return login{}, errNoPhone
	}
	return login{}, fmt.Errorf("there is no phone called %q. See ldh phones", name)
}

func (p *phones) forget(which func(login) bool) {
	if which(p.login) {
		p.login = login{}
	}
	p.Others = slices.DeleteFunc(p.Others, which)
}

// use makes this the phone in use. It takes the place of a saved one with the same name.
func (p *phones) use(l login) {
	p.forget(func(old login) bool { return old.isCalled(l.name()) })
	if p.Address != "" {
		p.Others = append(p.Others, p.login)
	}
	p.login = l
}

type client struct {
	login   login
	address *url.URL
	http    *http.Client
}

func newClient(l login) (*client, error) {
	text := l.Address
	if !strings.Contains(text, "://") {
		host, port, err := net.SplitHostPort(text)
		// The tunnel always comes with a name and HTTPS. An address in numbers has HTTPS only at these ports.
		if err == nil && (net.ParseIP(host) != nil || host == "localhost") && port != "8489" && !strings.HasSuffix(port, "443") {
			text = "http://" + text
		} else {
			text = "https://" + text
		}
	}
	address, err := url.Parse(text)
	if err != nil || address.Host == "" || (address.Scheme != "http" && address.Scheme != "https") {
		return nil, fmt.Errorf("%q isn't an address like http://192.168.1.50:8089", l.Address)
	}
	address = &url.URL{Scheme: address.Scheme, Host: address.Host}
	c := &client{login: l, address: address}
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if l.Certificate != "" {
		if address.Scheme != "https" {
			return nil, errNeedsHTTPS
		}
		pinned, err := readFingerprint(l.Certificate)
		if err != nil {
			return nil, err
		}
		// Go would refuse the phone's own certificate. So Go checks nothing here, and trusted does it instead.
		config.InsecureSkipVerify = true
		config.VerifyConnection = func(state tls.ConnectionState) error { return trusted(state, pinned) }
	}
	c.http = c.with(config)
	return c, nil
}

func (c *client) with(config *tls.Config) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = config
	return &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
		// The phone never redirects. Cloudflare Access does, to its login page, which must not get the key.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

var (
	errOtherCertificate = errors.New("other certificate")
	errNeedsHTTPS       = errors.New("a certificate fingerprint only works with an https address")
)

// trusted allows only the certificate that the user has compared, and no other, even if this computer trusts that one.
func trusted(state tls.ConnectionState, pinned [sha256.Size]byte) error {
	if len(state.PeerCertificates) == 0 || sha256.Sum256(state.PeerCertificates[0].Raw) != pinned {
		return errOtherCertificate
	}
	return nil
}

// verify does what Go does if nobody interferes.
func verify(state tls.ConnectionState, host string) error {
	others := x509.NewCertPool()
	for _, certificate := range state.PeerCertificates[1:] {
		others.AddCert(certificate)
	}
	_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{DNSName: host, Intermediates: others})
	return err
}

// peerCertificate is the fingerprint of the phone's certificate, and whether this computer trusts it anyway.
// It ends the connection before anything is sent.
func (c *client) peerCertificate() (fingerprint string, known bool, err error) {
	errSeen := errors.New("seen")
	probe := c.with(&tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, VerifyConnection: func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return errOtherCertificate
		}
		fingerprint = showFingerprint(sha256.Sum256(state.PeerCertificates[0].Raw))
		known = verify(state, c.address.Hostname()) == nil
		return errSeen
	}})
	response, err := probe.Head(c.address.String())
	if response != nil {
		response.Body.Close()
	}
	if !errors.Is(err, errSeen) {
		return "", false, noAnswer(err)
	}
	return fingerprint, known, nil
}

// noAnswer says more than Go does where the reason is known.
func noAnswer(err error) error {
	hint := ""
	// macOS keeps programs out of the local network until the user allows it. It doesn't say so, and lets its own curl through.
	if runtime.GOOS == "darwin" && errors.Is(err, syscall.EHOSTUNREACH) {
		hint = localNetworkHint
	}
	// That's how the phone treats a request without encryption at a port for HTTPS.
	var failed *url.Error
	if errors.Is(err, io.EOF) && errors.As(err, &failed) && strings.HasPrefix(failed.URL, "http://") {
		hint = ". If HTTPS is on there, use the address with https"
	}
	return fmt.Errorf("the phone doesn't answer: %w%s", err, hint)
}

const localNetworkHint = `

If the phone is on and in the same network, macOS may be keeping ldh out of it:
- Look under System Settings > Privacy & Security > Local Network, and allow the program that you use ldh in.
- Or use ldh in Apple's own Terminal, which doesn't need that.`

// behindAccess is whether Cloudflare Access has answered instead of the phone.
func behindAccess(response *http.Response) bool {
	if strings.Contains(response.Header.Get("Location"), "cloudflareaccess.com") {
		return true
	}
	// Without a page to log in on, for example if only service tokens are allowed.
	return response.Header.Get("Cf-Ray") != "" && !fromPhone(response) &&
		(response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden)
}

// fromPhone is whether this is an answer of the API, and not a web page of something in between.
func fromPhone(response *http.Response) bool {
	return strings.HasPrefix(response.Header.Get("Content-Type"), "application/json")
}

// needsAccess asks for the status without any key, to see whether Cloudflare Access lets that through.
func (c *client) needsAccess() (bool, error) {
	if c.address.Scheme != "https" {
		return false, nil
	}
	response, err := c.http.Get(c.address.String() + "/api/v1/status")
	if err != nil {
		return false, noAnswer(err)
	}
	response.Body.Close()
	return behindAccess(response), nil
}

// trust returns the fingerprint to save with a login, or nothing if the certificate is one that everybody trusts.
func (a *app) trust(l login) (string, error) {
	c, err := newClient(login{Address: l.Address})
	if err != nil {
		return "", err
	}
	if c.address.Scheme != "https" {
		if a.certificate != "" {
			return "", errNeedsHTTPS
		}
		return "", nil
	}
	// Given with the command, or else from last time. A mistake in it shows up before there is a connection.
	expected := a.certificate
	if expected == "" {
		expected = l.Certificate
	}
	var wanted [sha256.Size]byte
	if expected != "" {
		if wanted, err = readFingerprint(expected); err != nil {
			return "", err
		}
	}
	found, known, err := c.peerCertificate()
	switch {
	case err != nil:
		return "", err
	case expected != "" && showFingerprint(wanted) == found:
		return found, nil
	case a.certificate != "":
		return "", fmt.Errorf("the phone shows another certificate, with the fingerprint\n%s", found)
	case expected == "" && known:
		return "", nil
	}
	if expected != "" {
		fmt.Fprintln(a.err, "This isn't the certificate from last time. That's fine if somebody made a new one on the phone.")
	}
	question, save := "Are they the same?", found
	if known {
		fmt.Fprintf(a.err, "This computer trusts the new one, which has the fingerprint\n\n%s\n\n", found)
		question, save = "Use the new certificate from now on?", ""
	} else {
		fmt.Fprintf(a.err, "The phone has a certificate of its own. Compare its fingerprint with the one in the app, under\nConnect > Admin page > HTTPS:\n\n%s\n\n", found)
	}
	// Even --yes isn't an answer to this: somebody has to look.
	if yes, _ := a.agree(question); !yes {
		return "", errors.New("not connected, and nothing was sent. In a script, give the fingerprint with --certificate")
	}
	return save, nil
}

func showFingerprint(sum [sha256.Size]byte) string {
	parts := make([]string, len(sum))
	for i, part := range sum {
		parts[i] = fmt.Sprintf("%02X", part)
	}
	return strings.Join(parts, ":")
}

func readFingerprint(text string) (sum [sha256.Size]byte, err error) {
	raw, err := hex.DecodeString(strings.NewReplacer(":", "", " ", "", "\r", "", "\n", "").Replace(text))
	if err != nil || len(raw) != len(sum) {
		return sum, fmt.Errorf("%q isn't a SHA-256 fingerprint, like the one in the app under Connect > Admin page > HTTPS", text)
	}
	return [sha256.Size]byte(raw), nil
}

// name is what questions and messages call the phone.
func (c *client) name() string {
	if c.login.Name != "" {
		return c.login.Name
	}
	return c.address.Host
}

// apiError is an answer from the phone that says no.
type apiError struct{ message string }

// Error may quote what somebody else wrote, for example in a release.
func (e *apiError) Error() string { return oneLine(e.message) }

// call sends a request, and reads the answer into result unless that is nil.
func (c *client) call(method, path string, body, result any) ([]byte, error) {
	var content io.Reader
	if body != nil {
		text, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("this isn't valid JSON: %w", err)
		}
		content = bytes.NewReader(text)
	}
	request, err := http.NewRequest(method, c.address.String()+"/api/v1/"+path, content)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+c.login.Key)
	request.Header.Set("User-Agent", "ldh/"+version)
	// Without encryption, everybody on the way could read the service token.
	withAccess := c.address.Scheme == "https" && c.login.AccessID != ""
	if withAccess {
		request.Header.Set("CF-Access-Client-Id", c.login.AccessID)
		request.Header.Set("CF-Access-Client-Secret", c.login.AccessSecret)
	}
	response, err := c.http.Do(request)
	var strange *tls.CertificateVerificationError
	switch {
	case errors.Is(err, errOtherCertificate), errors.As(err, &strange):
		return nil, &apiError{fmt.Sprintf("%s has a certificate that you haven't compared, so nothing was sent to it. If the phone has a new one, log in again: ldh login %s", c.name(), quoted(c.login.name()))}
	case err != nil:
		return nil, noAnswer(err)
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(response.Body, 16<<20))
	if err != nil {
		return nil, fmt.Errorf("the phone stopped answering: %w", err)
	}
	switch {
	case response.StatusCode == http.StatusNoContent:
		return nil, nil
	case response.StatusCode < 300 && fromPhone(response):
		if result != nil {
			err = json.Unmarshal(answer, result)
		}
		return answer, err
	case fromPhone(response):
		var said struct{ Error string }
		if json.Unmarshal(answer, &said) == nil && said.Error != "" {
			return nil, &apiError{said.Error}
		}
	case behindAccess(response) && withAccess:
		return nil, &apiError{"Cloudflare Access doesn't accept the service token. It may have expired, or the application has no policy with the action Service Auth that includes it. For a new one: ldh login --access " + quoted(c.login.name())}
	case behindAccess(response):
		return nil, &apiError{"Cloudflare Access is in front of the phone. Log in with a service token: ldh login --access " + quoted(c.login.name())}
	}
	return nil, fmt.Errorf("no answer from LazyDroidHost at %s (HTTP %d)", c.address, response.StatusCode)
}

func isLoopback(host string) bool {
	return host == "localhost" || net.ParseIP(host).IsLoopback()
}

// The answers of the API, as far as they are used here. docs/API.md in the app's repository has all of it.

type status struct {
	// Whether the websites are on. Missing in versions up to beta 19.
	Awake *bool
	App   struct {
		Version string
		Update  struct {
			Available *string
			Activity  string
			Problem   *string
			CheckedAt *int64
		}
	}
	Phone struct {
		Model, Android string
		BatteryPercent *int
		Charging       *bool
		BatteryCelsius *float64
	}
	Domain struct {
		State   string
		Problem *string
	}
	Settings settings
	Sites    []site
	// Missing in versions up to beta 13, and if the phone doesn't say.
	Usage *needed
	// Missing in versions up to beta 23.
	Certificates []certificate
	// Missing in versions up to rc 3.
	GitServers []gitServer
	// The small apps in which web apps run.
	Runners []struct {
		Number  int
		Version int64
		Sites   []string
	}
	// Missing in versions up to 1.2.
	RunnerUpdates *runnerUpdates
}

// runnerUpdates says which Runners are older than those in the app, and whether they can be updated from here.
type runnerUpdates struct {
	Newest   int64
	Outdated []int
	Alone    bool
	Updating *int
	Problem  *string
}

// gitServer is where websites can come from, next to GitHub's releases. Several of them can share it.
type gitServer struct {
	ID, Name, Address, Host, Login string
	PublicKey                      *string
	Ready                          bool
	Sites                          []string
}

// certificate is one for HTTPS on the local network. Several websites can share it.
type certificate struct {
	ID, Name    string
	Names       []string
	ExpiresAt   *int64
	Fingerprint *string
	Sites       []string
	Admin       bool
}

type settings struct {
	StartWithPhone, OwnDomain, HasTunnelToken, Statistics bool
	AppUpdates                                            string
	// Missing in versions up to beta 15.
	AppLogDays, SiteLogDays *int
}

type site struct {
	ID, Name, Updates, Activity                   string
	Repo, Live, Available                         *string
	Port                                          int
	SinglePageApp, LocalNetwork, TemporaryAddress bool
	Versions                                      []siteVersion
	Addresses                                     []struct{ Kind, URL string }
	CheckedAt                                     *int64
	Problems                                      []string
	Last24h                                       struct{ Visitors int64 }
	// Missing in versions up to beta 23.
	HTTPS, AllowUnsigned *bool
	HTTPSPort            *int
	Certificate          *string
	// Null for GitHub's releases, and missing in versions up to rc 3.
	GitServer, Branch *string
	// Only for a web app with a program, and only from beta 17 on.
	Program *struct {
		State  string
		Runner *int
		// Missing in versions up to 1.2.
		RunnerVersion *int64
		Signer        *string
		// From beta 18 on.
		Trial bool
	}
	// Only if the web app wants to know something, and only from beta 18 on.
	AppSettings *appSettings
	// What the user calls it, or null. Missing in versions up to 1.2, which know nothing about the data of web apps either.
	DisplayName json.RawMessage
	// The new name of the repository on GitHub.
	MovedTo *string
	// Those that were here before, in small letters, and still have data of their own.
	EarlierRepos []string
}

type siteVersion struct {
	ID, Tag, Repo string
	InstalledAt   int64
	Live          bool
	Bytes         *int64
	// What in it can't be used, although it works. Only from 1.1.0 on.
	Warning *string
}

// ownName is what the user calls the website, or empty.
func (s site) ownName() string {
	var name string
	_ = json.Unmarshal(s.DisplayName, &name)
	return name
}

// These three are only for people to read, so they are safe to print.

// warning is that of the live version, or empty.
func (s site) warning() string {
	for _, v := range s.Versions {
		if v.Live && v.Warning != nil {
			return oneLine(*v.Warning)
		}
	}
	return ""
}

// title is the tag, with the repository if that isn't the website's current one.
func (s site) title(v siteVersion) string {
	if s.Repo != nil && *s.Repo != v.Repo {
		return oneLine(v.Tag + " of " + v.Repo)
	}
	return oneLine(v.Tag)
}

// label is the shortest text that surely means this website.
func (s site) label() string {
	if s.Repo != nil {
		return oneLine(*s.Repo)
	}
	return fmt.Sprint(s.Port)
}
