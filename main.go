// Command ldh manages a phone that runs LazyDroidHost, through the API of its admin page.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/term"
)

// Set by the release workflow.
var version = "dev"

const usage = `ldh manages a phone that runs LazyDroidHost.

  ldh login [name] <address>       Connect to a phone, for example http://192.168.1.50:8089
  ldh phones                       The phones you are connected to
  ldh use <phone>                  Which one the commands are for, from now on
  ldh rename <phone> <name>        Give a phone another name
  ldh logout [phone]               Forget the phone in use, or this one, and its key

  ldh status                       The phone and its websites
  ldh stop                         Put all websites to sleep. The phone still answers
  ldh start                        Wake them up again
  ldh show <site>                  One website, with its versions
  ldh add <repository> [name=value...]
                                   Add a website and install its newest version. For GitHub's
                                   releases, owner/repo is enough. For a git server that the phone
                                   has a login for, give the address, as for git clone
  ldh install <site>               Install the newest release now
  ldh check <site>                 Only look for a new release
  ldh rollback <site> [version]    Go live with another version, or else the one before
  ldh set <site> name=value...     Change repo, port, updates, single-page-app, local-network,
                                   temporary-address, position, its place in the list, runner, which
                                   one a new web app shares with others, https, https-port,
                                   certificate, allow-unsigned, branch, git-server, with none for
                                   GitHub's releases, or name, what you call it. With another repo,
                                   keep-data=on says that it's still the same web app
  ldh app-settings <site> [NAME=value | NAME ...]
                                   What a web app wants to know. For a secret, give only its
                                   name, and ldh asks for it. NAME= goes back to the default
  ldh remove <site>                Remove a website from the phone

  ldh stats [site]                 Visits and errors, and what the app needs
  ldh clear-stats [site]           Delete these numbers and start from zero
  ldh logs [site]                  What happened to the app, or each request to a website
  ldh clear-log [site]             Delete this log

  ldh settings [name=value...]     Show or change start-with-phone, app-updates, own-domain,
                                   statistics, app-log-days and website-log-days
  ldh certificates                 Those for HTTPS on the local network. Add them on the phone
  ldh git-servers                  Those that websites can come from. Add them on the phone
  ldh token                        Enter a new token for the tunnel of your own domain
  ldh backup [file]                Save the websites and settings
  ldh restore <file>               Replace the websites and settings with a backup
  ldh runners                      The small apps in which web apps run, and their versions
  ldh update                       Update the app on the phone, and its Runners
  ldh version                      The version of this program

For those who make web apps with a program:
  ldh new-key                      Create the key that proves that new versions come from you
  ldh pack <folder> [file]         Check a web app, and pack it into ldh-app.zip
  ldh sign <file> <owner/repo> <version>
                                   Sign an ldh-app.zip for one release

A <site> is its repository, name, port or ID. A <phone> is its name, or its address if it has none.
A name with spaces needs quotes: ldh use "Living room"

Options:
  --phone    Only this command is for another phone: ldh --phone attic status
  --range    With stats: 24h, 7d, 30d or 12m. Otherwise it's 24h
  --follow   With logs: go on with what is new, until you press Ctrl+C
  --errors   With logs: only what went wrong
  --no-bots  With logs: leave out requests by bots
  --lines    With logs: how many, for example --lines 500. Otherwise it's 50
  --output   With logs and clear-log: what the program of a web app has printed
  --key      With new-key and sign: the file with the key
  --json     Show the phone's answer as JSON
  --yes      Don't ask before removing or replacing something
  --access   With login: ask for a new Cloudflare Access service token. ldh notices by itself when it needs the first one
  --certificate
             With login: the fingerprint of the phone's own certificate, so that ldh needn't ask

Instead of a login, for example in a script, set LDH_URL and LDH_KEY, for Cloudflare Access
LDH_ACCESS_ID and LDH_ACCESS_SECRET, and for a certificate of the phone's own LDH_CERTIFICATE
with its fingerprint. Instead of a file with the key, set LDH_SIGNING_KEY.

Guide: https://github.com/LazyDroidHost/ldh-cli
`

// app is one run of the program. Everything outside of it is a field, for the tests.
type app struct {
	in  io.Reader
	out io.Writer
	err io.Writer
	// The file with the saved phones. If it's empty, configPath looks for the usual one.
	config string
	// Where programs keep their settings. Without it, os.UserConfigDir says so.
	configDir func() (string, error)
	env       func(string) string
	// secret asks for something that must not show up on the screen.
	secret func(prompt string) (string, error)
	pause  time.Duration

	json, yes, access      bool
	follow, errors, noBots bool
	output                 bool
	lines                  int
	key                    string
	phone                  string
	span                   string
	certificate            string
	client                 *client
}

func main() {
	a := &app{in: os.Stdin, out: os.Stdout, err: os.Stderr, env: os.Getenv, pause: time.Second}
	a.secret = a.askSecret
	if err := a.run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "ldh:", printable(err.Error()))
		os.Exit(1)
	}
}

func (a *app) run(args []string) error {
	flags := flag.NewFlagSet("ldh", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.BoolVar(&a.json, "json", false, "")
	flags.BoolVar(&a.yes, "yes", false, "")
	flags.BoolVar(&a.access, "access", false, "")
	flags.StringVar(&a.span, "range", "24h", "")
	flags.StringVar(&a.certificate, "certificate", "", "")
	flags.BoolVar(&a.follow, "follow", false, "")
	flags.BoolVar(&a.errors, "errors", false, "")
	flags.BoolVar(&a.noBots, "no-bots", false, "")
	flags.IntVar(&a.lines, "lines", 50, "")
	flags.BoolVar(&a.output, "output", false, "")
	flags.StringVar(&a.key, "key", "", "")
	flags.Func("phone", "", func(name string) error {
		// Such as --phone "$PHONE" in a script. Without this, the command would be for the phone in use.
		if a.phone = name; name == "" {
			return errors.New("the name is missing")
		}
		return nil
	})
	// The flag package stops at the first word. Options may come anywhere.
	var words []string
	for len(args) > 0 {
		if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
			words = []string{"help"}
			break
		} else if err != nil {
			return fmt.Errorf("%w. See ldh help", err)
		}
		if args = flags.Args(); len(args) > 0 {
			words, args = append(words, args[0]), args[1:]
		}
	}
	if len(words) == 0 {
		words = []string{"help"}
	}

	type command struct {
		// How many words may follow. A negative max means any number.
		min, max int
		run      func([]string) error
	}
	offline := map[string]command{
		"help":    {0, -1, func([]string) error { _, err := fmt.Fprint(a.out, usage); return err }},
		"version": {0, 0, func([]string) error { _, err := fmt.Fprintln(a.out, version); return err }},
		"login":   {1, 2, a.login},
		"phones":  {0, 0, a.phones},
		"use":     {1, 1, a.use},
		"rename":  {2, 2, a.rename},
		"logout":  {0, 1, a.logout},
		"new-key": {0, 0, a.newKey},
		"pack":    {1, 2, a.pack},
		"sign":    {3, 3, a.sign},
	}
	online := map[string]command{
		"status":       {0, 0, a.status},
		"start":        {0, 0, func([]string) error { return a.awake(true) }},
		"stop":         {0, 0, func([]string) error { return a.awake(false) }},
		"sites":        {0, 0, a.status},
		"show":         {1, 1, a.show},
		"add":          {1, -1, a.add},
		"install":      {1, 1, a.install},
		"check":        {1, 1, a.check},
		"rollback":     {1, 2, a.rollback},
		"set":          {2, -1, a.set},
		"remove":       {1, 1, a.remove},
		"app-settings": {1, -1, a.appSettings},
		"settings":     {0, -1, a.settings},
		"stats":        {0, 1, a.stats},
		"clear-stats":  {0, 1, a.clearStats},
		"logs":         {0, 1, a.logs},
		"clear-log":    {0, 1, a.clearLog},
		"certificates": {0, 0, a.certificates},
		"git-servers":  {0, 0, a.gitServers},
		"runners":      {0, 0, a.runners},
		"token":        {0, 0, a.token},
		"backup":       {0, 1, a.backup},
		"restore":      {1, 1, a.restore},
		"update":       {0, 0, a.update},
	}
	name, rest := words[0], words[1:]
	found, ok := offline[name]
	if !ok {
		if found, ok = online[name]; !ok {
			return fmt.Errorf("there is no command %q. See ldh help", name)
		}
	}
	if len(rest) < found.min || (found.max >= 0 && len(rest) > found.max) {
		return fmt.Errorf("%q needs other words after it. See ldh help", name)
	}
	if _, ok := offline[name]; ok && a.phone != "" && name != "logout" && name != "help" {
		return fmt.Errorf("--phone doesn't go with %q. See ldh help", name)
	}
	if _, ok := online[name]; ok {
		c, err := a.connect()
		if err != nil {
			return err
		}
		a.client = c
	}
	return found.run(rest)
}

// raw shows the phone's answer for --json, and says whether it did.
func (a *app) raw(answer []byte) bool {
	if a.json {
		fmt.Fprintln(a.out, strings.TrimSpace(string(answer)))
	}
	return a.json
}

// rawPart prints one field of an answer, as the phone has written it.
func (a *app) rawPart(answer []byte, field string) error {
	var parts map[string]json.RawMessage
	err := json.Unmarshal(answer, &parts)
	a.raw(parts[field])
	return err
}

func (a *app) status([]string) error {
	var s status
	answer, err := a.client.call("GET", "status", nil, &s)
	if err != nil || a.raw(answer) {
		return err
	}
	phone := []string{s.Phone.Model, "Android " + s.Phone.Android}
	if s.Phone.BatteryPercent != nil {
		battery := fmt.Sprintf("battery %d%%", *s.Phone.BatteryPercent)
		if s.Phone.Charging != nil && *s.Phone.Charging {
			battery += " and charging"
		}
		if s.Phone.BatteryCelsius != nil {
			battery += fmt.Sprintf(", %.0f °C", *s.Phone.BatteryCelsius)
		}
		phone = append(phone, battery)
	}
	if name := a.client.login.Name; name != "" {
		fmt.Fprintf(a.out, "%s: ", name)
	}
	fmt.Fprintf(a.out, "%s\nLazyDroidHost %s\n", oneLine(strings.Join(phone, ", ")), oneLine(s.App.Version))
	if u := s.Usage; u != nil {
		fmt.Fprintf(a.out, "Needs %s of the processor, %s of memory, %s of storage\n", percent(&u.CPUPercent), size(&u.MemoryBytes), size(&u.DiskBytes))
	}
	if s.Awake != nil && !*s.Awake {
		fmt.Fprintln(a.out, "The websites are asleep, and nobody can open them: ldh start")
	}
	if s.App.Update.Available != nil {
		fmt.Fprintf(a.out, "%s of the app is ready: ldh update\n", oneLine(*s.App.Update.Available))
	}
	if u := s.RunnerUpdates; u != nil && len(u.Outdated) > 0 {
		fmt.Fprintf(a.out, "%s: ldh update\n", needUpdate(u.Outdated))
	}
	fmt.Fprintf(a.out, "Your own domain: %s\n", oneLine(s.Domain.State))
	if s.Domain.Problem != nil {
		fmt.Fprintf(a.out, "  %s\n", oneLine(*s.Domain.Problem))
	}
	fmt.Fprintln(a.out)
	if len(s.Sites) == 0 {
		fmt.Fprintln(a.out, "No websites yet: ldh add owner/repo")
		return nil
	}
	table := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
	counted := s.Settings.Statistics
	fmt.Fprint(table, "WEBSITE\tVERSION\tPORT\t")
	if counted {
		fmt.Fprint(table, "VISITORS 24H\t")
	}
	fmt.Fprintln(table, "ADDRESS")
	for _, site := range s.Sites {
		address := "-"
		if len(site.Addresses) > 0 {
			address = site.Addresses[0].URL
		}
		name := oneLine(site.ownName())
		if name == "" {
			name = site.label()
		}
		fmt.Fprintf(table, "%s\t%s\t%d\t", name, or(site.Live, "welcome page"), site.Port)
		if counted {
			fmt.Fprintf(table, "%s\t", count(site.Last24h.Visitors))
		}
		fmt.Fprintln(table, oneLine(address))
	}
	if err := table.Flush(); err != nil {
		return err
	}
	for _, site := range s.Sites {
		a.troubles(site)
	}
	return nil
}

// awake wakes all websites up, or puts them to sleep.
func (a *app) awake(on bool) error {
	var s status
	if _, err := a.client.call("GET", "status", nil, &s); err != nil {
		return err
	}
	if s.Awake == nil {
		return a.tooOld(s)
	}
	path, now := "stop", "asleep. ldh start wakes them up"
	if on {
		path, now = "start", "awake"
	}
	answer, err := a.client.call("POST", path, nil, &s)
	if err != nil || a.raw(answer) {
		return err
	}
	if *s.Awake != on {
		return errors.New("the phone is still at it. See ldh status")
	}
	fmt.Fprintf(a.out, "The websites on %s are %s.\n", a.client.name(), now)
	return nil
}

func (a *app) tooOld(s status) error {
	return fmt.Errorf("LazyDroidHost %s on %s can't do this yet. It needs a newer version: ldh update", oneLine(s.App.Version), a.client.name())
}

// certificates shows those on the phone. Only there can anybody add one, so that its key doesn't travel.
func (a *app) certificates([]string) error {
	var s status
	answer, err := a.client.call("GET", "status", nil, &s)
	if err != nil {
		return err
	}
	if s.Certificates == nil {
		return a.tooOld(s)
	}
	if a.json {
		return a.rawPart(answer, "certificates")
	}
	if len(s.Certificates) == 0 {
		fmt.Fprintln(a.out, "No certificates yet. Add one in the app, under Connect > Certificates.")
		return nil
	}
	table := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
	for i, c := range s.Certificates {
		if i > 0 {
			fmt.Fprintln(table)
		}
		var users []string
		for _, site := range s.Sites {
			if slices.Contains(c.Sites, site.ID) {
				users = append(users, site.label())
			}
		}
		if c.Admin {
			users = append(users, "the admin page")
		}
		fmt.Fprintf(table, "%s\n  valid for\t%s\n", oneLine(c.Name), orNothing(c.Names))
		if c.ExpiresAt != nil {
			fmt.Fprintf(table, "  expires\t%s\n", time.UnixMilli(*c.ExpiresAt).Format("2006-01-02"))
		}
		fmt.Fprintf(table, "  used by\t%s\n  fingerprint\t%s\n", orNothing(users), or(c.Fingerprint, "can't be read. Replace it in the app"))
	}
	return table.Flush()
}

// gitServers shows those on the phone, with the keys that they have to know. Only on the phone can anybody add one, so that its
// login doesn't travel.
func (a *app) gitServers([]string) error {
	var s status
	answer, err := a.client.call("GET", "status", nil, &s)
	if err != nil {
		return err
	}
	if s.GitServers == nil {
		return a.tooOld(s)
	}
	if a.json {
		return a.rawPart(answer, "gitServers")
	}
	if len(s.GitServers) == 0 {
		fmt.Fprintln(a.out, "No git servers yet. Add one in the app, under Settings > Git servers.")
		return nil
	}
	table := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
	for i, server := range s.GitServers {
		if i > 0 {
			fmt.Fprintln(table)
		}
		var users []string
		for _, site := range s.Sites {
			if slices.Contains(server.Sites, site.ID) {
				users = append(users, site.label())
			}
		}
		login := map[string]string{"ssh-key": "SSH key", "password": "password or token"}[server.Login]
		if login == "" {
			login = server.Login
		}
		if !server.Ready {
			login += ", but it isn't on the phone. Enter it there again"
		}
		fmt.Fprintf(table, "%s\n  address\t%s\n  login\t%s\n  used by\t%s\n", oneLine(server.Name), oneLine(server.Address), oneLine(login), orNothing(users))
		if server.PublicKey != nil {
			fmt.Fprintf(table, "  public key\t%s\n", oneLine(*server.PublicKey))
		}
	}
	return table.Flush()
}

// orNothing is a list for people to read, and safe to print.
func orNothing(list []string) string {
	if len(list) == 0 {
		return "nothing"
	}
	return oneLine(strings.Join(list, ", "))
}

func (a *app) troubles(site site) {
	if site.Available != nil {
		fmt.Fprintf(a.out, "%s: %s is ready: ldh install %s\n", oneLine(site.Name), oneLine(*site.Available), site.label())
	}
	if site.MovedTo != nil {
		new := oneLine(*site.MovedTo)
		fmt.Fprintf(a.out, "%s: its repository is now called %s: ldh set %s repo=%s\n", oneLine(site.Name), new, oneLine(site.ID), new)
	}
	for _, problem := range site.Problems {
		fmt.Fprintf(a.out, "%s: %s\n", oneLine(site.Name), oneLine(problem))
	}
	a.warn(site)
}

// warn says what in the live version can't be used. It's no failure: the website works.
func (a *app) warn(site site) {
	if warning := site.warning(); warning != "" {
		fmt.Fprintf(a.out, "%s: %s\n", oneLine(site.Name), warning)
	}
}

func (a *app) show(words []string) error {
	site, err := a.find(words[0])
	if err != nil {
		return err
	}
	return a.print(site)
}

func (a *app) print(site site) error {
	if a.json {
		answer, err := a.client.call("GET", "sites/"+site.ID, nil, nil)
		a.raw(answer)
		return err
	}
	// The names of these are only there.
	var s status
	if site.Certificate != nil || site.GitServer != nil {
		if _, err := a.client.call("GET", "status", nil, &s); err != nil {
			return err
		}
	}
	table := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
	fmt.Fprintf(table, "name\t%s\nrepo\t%s\n", oneLine(site.Name), or(site.Repo, "-"))
	if site.GitServer != nil {
		name := "gone. Choose one of ldh git-servers"
		for _, server := range s.GitServers {
			if server.ID == *site.GitServer {
				name = server.Name
			}
		}
		fmt.Fprintf(table, "branch\t%s\ngit-server\t%s\n", or(site.Branch, "-"), oneLine(name))
	}
	fmt.Fprintf(table, "id\t%s\nport\t%d\nupdates\t%s\nsingle-page-app\t%t\nlocal-network\t%t\ntemporary-address\t%t\n",
		oneLine(site.ID), site.Port, oneLine(site.Updates), site.SinglePageApp, site.LocalNetwork, site.TemporaryAddress)
	if site.HTTPS != nil {
		fmt.Fprintf(table, "https\t%t\n", *site.HTTPS)
	}
	if site.HTTPSPort != nil {
		fmt.Fprintf(table, "https-port\t%d\n", *site.HTTPSPort)
	}
	if site.Certificate != nil {
		name := "gone. Choose one of ldh certificates"
		for _, c := range s.Certificates {
			if c.ID == *site.Certificate {
				name = c.Name
			}
		}
		fmt.Fprintf(table, "certificate\t%s\n", oneLine(name))
	}
	if site.AllowUnsigned != nil {
		fmt.Fprintf(table, "allow-unsigned\t%t\n", *site.AllowUnsigned)
	}
	for _, address := range site.Addresses {
		fmt.Fprintf(table, "address\t%s\n", oneLine(address.URL))
	}
	if p := site.Program; p != nil {
		state := p.State
		if p.Runner != nil && state != "needs-runner" {
			state += fmt.Sprintf(", in Runner %d", *p.Runner)
			if p.RunnerVersion != nil {
				state += fmt.Sprintf(" version %d", *p.RunnerVersion)
			}
		}
		if p.Trial {
			state += ", on trial"
		}
		fmt.Fprintf(table, "program\t%s\n", oneLine(state))
		if p.Signer != nil {
			fmt.Fprintf(table, "signed with\t%s\n", oneLine(*p.Signer))
		} else if site.AllowUnsigned != nil {
			fmt.Fprintln(table, "signed with\tnothing. Nobody knows who made it")
		}
	}
	for _, v := range site.Versions {
		live := ""
		if v.Live {
			live = ", live"
		}
		fmt.Fprintf(table, "version\t%s, installed %s%s\n", site.title(v), time.UnixMilli(v.InstalledAt).Format("2006-01-02 15:04"), bytesOf(v)+live)
	}
	if err := table.Flush(); err != nil {
		return err
	}
	a.troubles(site)
	return nil
}

func (a *app) add(words []string) error {
	fields, err := fieldsOf(words[1:], siteNames)
	if err != nil {
		return err
	}
	fields["repo"] = words[0]
	var added site
	if _, err := a.client.call("POST", "sites", fields, &added); err != nil {
		return err
	}
	// A new website has no earlier check that could be mistaken for this one.
	return a.finish(added.ID, nil)
}

func (a *app) install(words []string) error { return a.start(words[0], "install") }
func (a *app) check(words []string) error   { return a.start(words[0], "check") }

func (a *app) start(name, action string) error {
	site, err := a.find(name)
	if err != nil {
		return err
	}
	if _, err := a.client.call("POST", "sites/"+site.ID+"/"+action, nil, nil); err != nil {
		return err
	}
	return a.finish(site.ID, site.CheckedAt)
}

// finish waits until the check that has just begun is over, and fails if it found a problem.
func (a *app) finish(id string, before *int64) error {
	last := ""
	for end := time.Now().Add(15 * time.Minute); time.Now().Before(end); time.Sleep(a.pause) {
		var now site
		if _, err := a.client.call("GET", "sites/"+id, nil, &now); err != nil {
			return err
		}
		if now.Activity != "idle" && now.Activity != last {
			last = now.Activity
			if last != "" {
				fmt.Fprintln(a.err, oneLine(strings.ToUpper(last[:1])+last[1:])+"...")
			}
		}
		if now.Activity != "idle" || now.CheckedAt == nil || (before != nil && *now.CheckedAt == *before) {
			continue
		}
		if a.json {
			if err := a.print(now); err != nil {
				return err
			}
		} else {
			switch {
			case now.Available != nil:
				fmt.Fprintf(a.out, "%s of %s is ready: ldh install %s\n", oneLine(*now.Available), oneLine(now.Name), now.label())
			case len(now.Problems) == 0:
				fmt.Fprintf(a.out, "%s is at %s.\n", oneLine(now.Name), or(now.Live, "the welcome page"))
				a.warn(now)
			}
			for _, address := range now.Addresses {
				fmt.Fprintln(a.out, oneLine(address.URL))
			}
		}
		if len(now.Problems) > 0 {
			return errors.New(oneLine(strings.Join(now.Problems, " ")))
		}
		return nil
	}
	return errors.New("the phone is still at it after 15 minutes. See ldh status")
}

func (a *app) rollback(words []string) error {
	site, err := a.find(words[0])
	if err != nil {
		return err
	}
	var target *siteVersion
	for i, v := range site.Versions { // Newest first.
		switch {
		case len(words) == 2 && (v.Tag == words[1] || v.ID == words[1]):
			target = &site.Versions[i]
		case len(words) == 1 && v.Live && i+1 < len(site.Versions):
			target = &site.Versions[i+1]
		}
		if target != nil {
			break
		}
	}
	if target == nil {
		return fmt.Errorf("the phone doesn't have that version of %s. See ldh show %s", oneLine(site.Name), site.label())
	}
	if _, err := a.client.call("POST", "sites/"+site.ID+"/versions/"+url.PathEscape(target.ID)+"/activate", nil, nil); err != nil {
		return err
	}
	for range 20 {
		if site, err = a.find(site.ID); err != nil {
			return err
		}
		for _, v := range site.Versions {
			if v.ID == target.ID && v.Live {
				if a.json {
					return a.print(site)
				}
				fmt.Fprintf(a.out, "%s is at %s.\n", oneLine(site.Name), site.title(*target))
				a.warn(site)
				return nil
			}
		}
		time.Sleep(a.pause)
	}
	return errors.New("the phone didn't switch. See ldh status")
}

func (a *app) set(words []string) error {
	site, err := a.find(words[0])
	if err != nil {
		return err
	}
	fields, err := fieldsOf(words[1:], siteNames)
	if err != nil {
		return err
	}
	a.askForData(site, fields)
	before := site.CheckedAt
	if _, err := a.client.call("PATCH", "sites/"+site.ID, fields, &site); err != nil {
		return err
	}
	if _, ok := fields["repo"]; ok {
		return a.finish(site.ID, before)
	}
	return a.print(site)
}

// askForData adds what becomes of the data of a web app, if it gets another repository and nobody has said so yet. Without an answer,
// the phone takes it for another web app: nobody else may get to see the data by accident.
func (a *app) askForData(site site, fields map[string]any) {
	repo, _ := fields["repo"].(string)
	if _, said := fields["keepData"]; said || repo == "" || site.Repo == nil || site.DisplayName == nil || strings.EqualFold(repo, *site.Repo) {
		return
	}
	if site.MovedTo != nil && strings.EqualFold(repo, *site.MovedTo) {
		fields["keepData"] = true
		return
	}
	if site.Program == nil {
		return
	}
	if slices.Contains(site.EarlierRepos, strings.ToLower(repo)) {
		fmt.Fprintf(a.err, "%s was here before, and goes on with its own data from then. To give it the data of %s instead, add keep-data=on.\n", oneLine(repo), site.label())
		return
	}
	if !a.yes {
		question := fmt.Sprintf("Is %s still the same web app, only with a new name or place? Then it keeps its data and settings, also the secret ones.", repo)
		if yes, answered := a.agree(oneLine(question)); answered {
			fields["keepData"] = yes
			return
		}
	}
	fmt.Fprintf(a.err, "%s doesn't get the data of %s. If it's still the same web app, add keep-data=on.\n", oneLine(repo), site.label())
}

func (a *app) remove(words []string) error {
	site, err := a.find(words[0])
	if err != nil {
		return err
	}
	if err := a.confirm(fmt.Sprintf("Remove %s from %s?", site.label(), a.client.name())); err != nil {
		return err
	}
	if _, err := a.client.call("DELETE", "sites/"+site.ID, nil, nil); err != nil {
		return err
	}
	fmt.Fprintf(a.err, "Removed %s from %s.\n", site.label(), a.client.name())
	return nil
}

func (a *app) settings(words []string) error {
	method, body := "GET", any(nil)
	if len(words) > 0 {
		fields, err := fieldsOf(words, settingNames)
		if err != nil {
			return err
		}
		method, body = "PATCH", fields
	}
	var s settings
	answer, err := a.client.call(method, "settings", body, &s)
	if err != nil || a.raw(answer) {
		return err
	}
	table := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
	fmt.Fprintf(table, "start-with-phone\t%t\napp-updates\t%s\nown-domain\t%t\nstatistics\t%t\ntunnel token\t%s\n",
		s.StartWithPhone, oneLine(s.AppUpdates), s.OwnDomain, s.Statistics, map[bool]string{true: "saved", false: "none"}[s.HasTunnelToken])
	if s.AppLogDays != nil && s.SiteLogDays != nil {
		fmt.Fprintf(table, "app-log-days\t%d\nwebsite-log-days\t%d\n", *s.AppLogDays, *s.SiteLogDays)
	}
	return table.Flush()
}

func (a *app) token([]string) error {
	// Before the question, so that nobody enters it for nothing.
	if a.client.address.Scheme != "https" {
		return errors.New("a tunnel token can only be changed over https")
	}
	token, err := a.secret("Token or install command from Cloudflare: ")
	if err != nil {
		return err
	}
	if _, err := a.client.call("PATCH", "settings", map[string]any{"tunnelToken": token}, nil); err != nil {
		return err
	}
	fmt.Fprintln(a.err, "Saved.")
	return nil
}

func (a *app) backup(words []string) error {
	answer, err := a.client.call("GET", "backup", nil, nil)
	if err != nil {
		return err
	}
	if len(words) == 0 || words[0] == "-" {
		_, err := fmt.Fprintln(a.out, string(answer))
		return err
	}
	if err := os.WriteFile(words[0], append(answer, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(a.err, "Saved to %s.\n", words[0])
	return nil
}

func (a *app) restore(words []string) error {
	text, err := os.ReadFile(words[0])
	if err != nil {
		return err
	}
	if err := a.confirm("Replace all websites and settings on " + a.client.name() + " with those in " + words[0] + "?"); err != nil {
		return err
	}
	if _, err := a.client.call("PUT", "backup", json.RawMessage(text), nil); err != nil {
		return err
	}
	fmt.Fprintln(a.err, "Restored. "+a.client.name()+" now downloads the websites.")
	return nil
}

func (a *app) update([]string) error {
	var before, now status
	if _, err := a.client.call("GET", "status", nil, &before); err != nil {
		return err
	}
	if _, err := a.client.call("POST", "app/check", nil, nil); err != nil {
		return err
	}
	for range 120 {
		time.Sleep(a.pause)
		now = status{}
		if _, err := a.client.call("GET", "status", nil, &now); err != nil {
			return err
		}
		u := now.App.Update
		checked := u.CheckedAt != nil && (before.App.Update.CheckedAt == nil || *u.CheckedAt != *before.App.Update.CheckedAt)
		if u.Activity == "idle" && (checked || u.Problem != nil) {
			break
		}
	}
	u := now.App.Update
	if u.Problem != nil {
		// The Runners are on the phone already, so they don't need GitHub.
		if err := a.updateRunners(now); err != nil {
			return err
		}
		return errors.New(oneLine(*u.Problem))
	}
	if u.Available == nil {
		fmt.Fprintf(a.out, "LazyDroidHost %s is the newest version.\n", oneLine(now.App.Version))
		return a.updateRunners(now)
	}
	if _, err := a.client.call("POST", "app/install", nil, nil); err != nil {
		return err
	}
	fmt.Fprintf(a.err, "Updating %s from %s to %s. The websites are offline for a few seconds.\n", a.client.name(), oneLine(now.App.Version), oneLine(*u.Available))
	for end := time.Now().Add(10 * time.Minute); time.Now().Before(end); time.Sleep(a.pause) {
		var after status
		if _, err := a.client.call("GET", "status", nil, &after); err != nil {
			var refused *apiError
			if errors.As(err, &refused) {
				return err
			}
			continue // While the app restarts, nobody answers.
		}
		if after.App.Version != now.App.Version {
			fmt.Fprintf(a.out, "LazyDroidHost %s is running.\n", oneLine(after.App.Version))
			return a.updateRunners(after)
		}
		if after.App.Update.Problem != nil {
			return errors.New(oneLine(*after.App.Update.Problem))
		}
	}
	return errors.New("the phone didn't come back with the new version. Look at its screen")
}

// needUpdate names those Runners, and says that they need an update.
func needUpdate(numbers []int) string {
	if len(numbers) == 1 {
		return fmt.Sprintf("Runner %d needs an update", numbers[0])
	}
	var list []string
	for _, number := range numbers {
		list = append(list, strconv.Itoa(number))
	}
	last := len(list) - 1
	return fmt.Sprintf("Runners %s and %s need an update", strings.Join(list[:last], ", "), list[last])
}

// updateRunners brings the small apps up to date that belong to the app on the phone. An older app does that alone, or not at all.
func (a *app) updateRunners(s status) error {
	u := s.RunnerUpdates
	if u == nil || len(u.Outdated) == 0 {
		return nil
	}
	if !u.Alone {
		fmt.Fprintf(a.out, "%s too. Somebody has to tap Update on the phone, at the top of Websites.\n", needUpdate(u.Outdated))
		return nil
	}
	fmt.Fprintf(a.err, "%s too. Each web app is offline for a few seconds.\n", needUpdate(u.Outdated))
	_, refused := a.client.call("POST", "runners/update", nil, nil)
	// It may take a moment until the first one starts.
	for idle := 0; idle < 5; {
		time.Sleep(a.pause)
		var now status
		if _, err := a.client.call("GET", "status", nil, &now); err != nil {
			return err
		}
		if u = now.RunnerUpdates; u == nil || len(u.Outdated) == 0 {
			fmt.Fprintln(a.out, "All Runners are up to date.")
			return nil
		}
		// The phone may have started by itself, right after its own update.
		if u.Updating != nil {
			idle = 0
		} else if idle++; refused != nil {
			return refused
		}
	}
	if u.Problem != nil {
		return errors.New(oneLine(*u.Problem))
	}
	return fmt.Errorf("%s still. Tap Update on the phone, at the top of Websites", needUpdate(u.Outdated))
}

// runners shows the small apps in which web apps run.
func (a *app) runners([]string) error {
	var s status
	answer, err := a.client.call("GET", "status", nil, &s)
	if err != nil {
		return err
	}
	if s.Runners == nil {
		return a.tooOld(s)
	}
	if a.json {
		return a.rawPart(answer, "runners")
	}
	if len(s.Runners) == 0 {
		fmt.Fprintln(a.out, "No Runners yet. The first web app with a program needs one, and the app then asks for it.")
		return nil
	}
	names := map[string]string{}
	for _, site := range s.Sites {
		names[site.ID] = site.Name
	}
	table := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "RUNNER\tVERSION\tWEB APPS")
	for _, runner := range s.Runners {
		var in []string
		for _, id := range runner.Sites {
			in = append(in, names[id])
		}
		state := ""
		if u := s.RunnerUpdates; u != nil && runner.Version < u.Newest {
			state = fmt.Sprintf(", %d is ready", u.Newest)
		}
		fmt.Fprintf(table, "%d\t%d%s\t%s\n", runner.Number, runner.Version, state, orNothing(in))
	}
	if err := table.Flush(); err != nil {
		return err
	}
	if u := s.RunnerUpdates; u != nil && len(u.Outdated) > 0 {
		fmt.Fprintln(a.out, "To update them: ldh update")
	}
	return nil
}

// find looks a website up by what people call it.
func (a *app) find(name string) (site, error) {
	var sites []site
	if _, err := a.client.call("GET", "sites", nil, &sites); err != nil {
		return site{}, err
	}
	var found []site
	for _, s := range sites {
		if s.ID == name {
			return s, nil
		}
		if strings.EqualFold(s.Name, name) || (s.Repo != nil && strings.EqualFold(*s.Repo, name)) || strconv.Itoa(s.Port) == name {
			found = append(found, s)
		}
	}
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		return site{}, fmt.Errorf("%s has no website %q. See ldh status", a.client.name(), name)
	default:
		return site{}, fmt.Errorf("%s has %d websites called %q. Use the port instead", a.client.name(), len(found), name)
	}
}

func (a *app) confirm(question string) error {
	if a.yes {
		return nil
	}
	yes, answered := a.agree(oneLine(question))
	switch {
	case yes:
		return nil
	case !answered:
		return errors.New("nobody there to ask. Use --yes")
	}
	return errors.New("nothing changed")
}

// agree also says whether anybody was there to answer.
func (a *app) agree(question string) (yes, answered bool) {
	fmt.Fprint(a.err, question+" [y/N] ")
	answer, err := a.line()
	answer = strings.ToLower(answer)
	return answer == "y" || answer == "yes", err == nil || answer != ""
}

// line reads no further than the end of the line. What follows may be the answer to the next question.
func (a *app) line() (string, error) {
	var line []byte
	for one := make([]byte, 1); ; {
		n, err := a.in.Read(one)
		if n > 0 && one[0] != '\n' {
			line = append(line, one[0])
		}
		if err != nil || (n > 0 && one[0] == '\n') {
			return strings.TrimSpace(string(line)), err
		}
	}
}

func (a *app) askSecret(prompt string) (string, error) {
	fmt.Fprint(a.err, prompt)
	if fd := int(os.Stdin.Fd()); term.IsTerminal(fd) {
		text, err := term.ReadPassword(fd)
		fmt.Fprintln(a.err)
		return strings.TrimSpace(string(text)), err
	}
	// From a pipe, for example out of a password manager. One line for each question.
	line, _ := a.line()
	fmt.Fprintln(a.err)
	return line, nil
}

// or is a text for people to read, and safe to print.
func or(text *string, otherwise string) string {
	if text == nil {
		return otherwise
	}
	return oneLine(*text)
}

// What people type, and what the API calls it.
var siteNames = map[string]string{
	"repo": "repo", "port": "port", "updates": "updates", "single-page-app": "singlePageApp",
	"local-network": "localNetwork", "temporary-address": "temporaryAddress", "position": "position", "runner": "runner",
	"https": "https", "https-port": "httpsPort", "certificate": "certificate", "allow-unsigned": "allowUnsigned",
	"git-server": "gitServer", "branch": "branch", "name": "displayName", "keep-data": "keepData",
}
var settingNames = map[string]string{"start-with-phone": "startWithPhone", "app-updates": "appUpdates", "own-domain": "ownDomain", "statistics": "statistics",
	"app-log-days": "appLogDays", "website-log-days": "siteLogDays"}

// fieldsOf turns words like port=8095 into the fields of a request. The phone checks the values.
func fieldsOf(words []string, names map[string]string) (map[string]any, error) {
	fields := map[string]any{}
	for _, word := range words {
		name, value, ok := strings.Cut(word, "=")
		field := names[name]
		if !ok || field == "" {
			return nil, fmt.Errorf("%q isn't a setting with a value, like port=8095. See ldh help", word)
		}
		number, err := strconv.Atoi(value)
		switch {
		case field == "gitServer" && value == "none":
			fields[field] = nil
		case field == "repo" || field == "certificate" || field == "gitServer" || field == "branch" || field == "displayName":
			fields[field] = value
		case (field == "port" || field == "httpsPort" || field == "position" || field == "runner" || strings.HasSuffix(field, "Days")) && err == nil:
			fields[field] = number
		case value == "on" || value == "true" || value == "yes":
			fields[field] = true
		// "off" is also one of the values for updates.
		case field != "updates" && field != "appUpdates" && (value == "off" || value == "false" || value == "no"):
			fields[field] = false
		default:
			fields[field] = value
		}
	}
	return fields, nil
}
