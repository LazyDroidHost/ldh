package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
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

func configFile() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = "."
	}
	return filepath.Join(dir, "ldh", "login.json")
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
		// Only the tunnel has HTTPS, and it always comes with a name instead of numbers.
		if host, _, err := net.SplitHostPort(text); err == nil && (net.ParseIP(host) != nil || host == "localhost") {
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
	return &client{l, address, &http.Client{
		Timeout: 30 * time.Second,
		// The phone never redirects. Cloudflare Access does, to its login page, which must not get the key.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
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

func (e *apiError) Error() string { return e.message }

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
	if c.login.AccessID != "" {
		request.Header.Set("CF-Access-Client-Id", c.login.AccessID)
		request.Header.Set("CF-Access-Client-Secret", c.login.AccessSecret)
	}
	response, err := c.http.Do(request)
	if err != nil {
		return nil, fmt.Errorf("the phone doesn't answer: %w", err)
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(response.Body, 16<<20))
	if err != nil {
		return nil, fmt.Errorf("the phone stopped answering: %w", err)
	}
	fromPhone := strings.HasPrefix(response.Header.Get("Content-Type"), "application/json")
	switch {
	case response.StatusCode == http.StatusNoContent:
		return nil, nil
	case response.StatusCode < 300 && fromPhone:
		if result != nil {
			err = json.Unmarshal(answer, result)
		}
		return answer, err
	case fromPhone:
		var said struct{ Error string }
		if json.Unmarshal(answer, &said) == nil && said.Error != "" {
			return nil, &apiError{said.Error}
		}
	case strings.Contains(response.Header.Get("Location"), "cloudflareaccess.com") || response.StatusCode == http.StatusForbidden:
		return nil, &apiError{"Cloudflare Access is in front of the phone. Log in with a service token: ldh login --access " + c.address.String()}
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
	// Only for a web app with a program, and only from beta 17 on.
	Program *struct {
		State  string
		Runner *int
		Signer *string
		// From beta 18 on.
		Trial bool
	}
	// Only if the web app wants to know something, and only from beta 18 on.
	AppSettings *appSettings
}

type siteVersion struct {
	ID, Tag, Repo string
	InstalledAt   int64
	Live          bool
	Bytes         *int64
}

// title is the tag, with the repository if that isn't the website's current one.
func (s site) title(v siteVersion) string {
	if s.Repo != nil && *s.Repo != v.Repo {
		return v.Tag + " of " + v.Repo
	}
	return v.Tag
}

// label is the shortest text that surely means this website.
func (s site) label() string {
	if s.Repo != nil {
		return *s.Repo
	}
	return fmt.Sprint(s.Port)
}
