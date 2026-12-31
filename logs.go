package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"
)

// The logs of the app and of the websites. docs/API.md in the app's repository has all of it.

type logEntry struct {
	N, Time int64
	Text    string
	Error   bool
	Request *struct {
		Method, Path string
		Status       int
		Bytes        int64
		Ms           float64
		Country      *string
		Bot          bool
	}
}

func (e logEntry) String() string {
	line := time.UnixMilli(e.Time).Format("2006-01-02 15:04:05") + "  "
	r := e.Request
	if r == nil {
		if e.Error {
			line += "PROBLEM  "
		}
		return line + strings.ReplaceAll(printable(e.Text), "\n", "\n    ")
	}
	parts := []string{fmt.Sprint(r.Status), oneLine(r.Method + " " + r.Path), size(&r.Bytes), millis(&r.Ms)}
	if r.Country != nil {
		parts = append(parts, oneLine(*r.Country))
	}
	if r.Bot {
		parts = append(parts, "bot")
	}
	return line + strings.Join(parts, "  ")
}

// printable leaves out what a terminal could take for a command.
func printable(text string) string {
	return strings.Map(func(r rune) rune {
		if r != '\n' && hidden(r) {
			return -1
		}
		return r
	}, text)
}

// oneLine is printable for a text that has to stay in its line, such as a cell of a table or a question.
func oneLine(text string) string {
	return strings.ReplaceAll(printable(text), "\n", " ")
}

func (a *app) logs(words []string) error {
	if a.lines < 1 {
		return errors.New("--lines has to be a number from 1 on")
	}
	path := "log"
	if len(words) == 1 {
		site, err := a.find(words[0])
		if err != nil {
			return err
		}
		path = "sites/" + site.ID + "/" + a.logName()
	} else if a.output {
		return errors.New("--output needs a website. See ldh help")
	}
	filter := ""
	if a.errors {
		filter += "&errors=true"
	}
	if a.noBots {
		filter += "&bots=false"
	}
	// The phone starts with the newest one. On a screen, that belongs at the end.
	var found []json.RawMessage
	before := ""
	for len(found) < a.lines {
		entries, more, err := a.logPage(fmt.Sprintf("%s?limit=%d%s%s", path, min(a.lines-len(found), 1000), filter, before))
		if err != nil {
			return tooOld(err)
		}
		found = append(found, entries...)
		if !more || len(entries) == 0 {
			break
		}
		before = fmt.Sprintf("&before=%d", number(entries[len(entries)-1]))
	}
	last := int64(0)
	if len(found) > 0 {
		last = number(found[0])
	}
	if err := a.printLog(found); err != nil || !a.follow {
		return err
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	defer signal.Stop(stop)
	fails := 0
	for {
		select {
		case <-stop:
			return nil
		case <-time.After(2 * a.pause):
		}
		entries, _, err := a.logPage(fmt.Sprintf("%s?limit=1000%s&after=%d", path, filter, last))
		if err != nil {
			var said *apiError
			// For example while the app updates itself.
			if fails++; errors.As(err, &said) || fails > 60 {
				return err
			}
			continue
		}
		fails = 0
		if len(entries) > 0 {
			last = number(entries[0])
		}
		if err := a.printLog(entries); err != nil {
			return err
		}
	}
}

// logName is that of a website itself, or of what its program prints.
func (a *app) logName() string {
	if a.output {
		return "output"
	}
	return "log"
}

func (a *app) logPage(path string) ([]json.RawMessage, bool, error) {
	var page struct {
		Entries []json.RawMessage
		More    bool
	}
	_, err := a.client.call("GET", path, nil, &page)
	return page.Entries, page.More, err
}

func number(entry json.RawMessage) int64 {
	var e logEntry
	_ = json.Unmarshal(entry, &e)
	return e.N
}

// printLog shows entries from the oldest to the newest, with --json as one object in each line.
func (a *app) printLog(entries []json.RawMessage) error {
	for i := len(entries) - 1; i >= 0; i-- {
		if a.json {
			fmt.Fprintln(a.out, string(entries[i]))
			continue
		}
		var e logEntry
		if err := json.Unmarshal(entries[i], &e); err != nil {
			return err
		}
		fmt.Fprintln(a.out, e)
	}
	return nil
}

func (a *app) clearLog(words []string) error {
	path, what := "log", "the app"
	if len(words) == 1 {
		site, err := a.find(words[0])
		if err != nil {
			return err
		}
		path, what = "sites/"+site.ID+"/"+a.logName(), site.label()
	} else if a.output {
		return errors.New("--output needs a website. See ldh help")
	}
	if err := a.confirm("Delete the log of " + what + " on " + a.client.name() + "?"); err != nil {
		return err
	}
	if _, err := a.client.call("DELETE", path, nil, nil); err != nil {
		return tooOld(err)
	}
	fmt.Fprintln(a.err, "Deleted.")
	return nil
}
