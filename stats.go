package main

import (
	"errors"
	"fmt"
	"strings"
	"text/tabwriter"
)

// What the app needs right now, and what the websites do. docs/API.md in the app's repository has all of it.

type needed struct {
	CPUPercent             float64
	MemoryBytes, DiskBytes int64
	Parts                  []struct {
		Kind                   string
		Site                   *string
		CPUPercent             *float64
		MemoryBytes, DiskBytes *int64
	}
}

type numbers struct {
	Requests, Visitors, Views, Bytes, Bots, Errors int64
	MedianMs, SlowMs                               *float64
}

type counted struct {
	Name  string
	Count int64
}

type stats struct {
	Collecting                           bool
	Total                                numbers
	Pages, Missing, Referrers, Countries []counted
	Sites                                []struct {
		ID, Name string
		Total    numbers
	}
}

var spans = map[string]string{"24h": "the last 24 hours", "7d": "the last 7 days", "30d": "the last 30 days", "12m": "the last 12 months"}

func (a *app) stats(words []string) error {
	if spans[a.span] == "" {
		return errors.New("--range has to be 24h, 7d, 30d or 12m")
	}
	path, title := "stats", "All websites"
	if len(words) == 1 {
		site, err := a.find(words[0])
		if err != nil {
			return err
		}
		path, title = "sites/"+site.ID+"/stats", site.label()
	}
	var s stats
	answer, err := a.client.call("GET", path+"?range="+a.span, nil, &s)
	if err != nil {
		return tooOld(err)
	}
	if a.raw(answer) {
		return nil
	}
	fmt.Fprintf(a.out, "%s, %s\n\n", title, spans[a.span])
	table := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "WEBSITE\tVISITORS\tPAGE VIEWS\tREQUESTS\tDATA\tERRORS\tTYPICAL\tSLOW")
	row := func(name string, n numbers) {
		fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", oneLine(name), count(n.Visitors), count(n.Views), count(n.Requests), size(&n.Bytes),
			count(n.Errors), millis(n.MedianMs), millis(n.SlowMs))
	}
	for _, one := range s.Sites {
		row(one.Name, one.Total)
	}
	if len(s.Sites) != 1 {
		row(map[bool]string{true: "all", false: title}[len(words) == 0], s.Total)
	}
	if err := table.Flush(); err != nil {
		return err
	}
	if s.Total.Bots > 0 {
		fmt.Fprintf(a.out, "%s of the requests came from bots.\n", count(s.Total.Bots))
	}
	lists := []struct {
		title   string
		entries []counted
	}{{"LINKS FROM", s.Referrers}, {"COUNTRIES", s.Countries}}
	if len(words) == 1 { // The same page can be on each of them.
		lists = append(lists[:0:0], append([]struct {
			title   string
			entries []counted
		}{{"PAGES", s.Pages}, {"NOT FOUND", s.Missing}}, lists...)...)
	}
	for _, list := range lists {
		if len(list.entries) == 0 {
			continue
		}
		fmt.Fprintf(a.out, "\n%s\n", list.title)
		table := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
		for _, entry := range list.entries[:min(len(list.entries), 10)] {
			fmt.Fprintf(table, "%s\t%s\n", oneLine(entry.Name), count(entry.Count))
		}
		if err := table.Flush(); err != nil {
			return err
		}
	}
	if !s.Collecting {
		fmt.Fprintln(a.out, "\nNothing new is counted now. To switch it on: ldh settings statistics=on")
	}
	if len(words) == 1 {
		return nil
	}
	return a.needs()
}

// needs shows who needs how much of the phone right now.
func (a *app) needs() error {
	var now status
	if _, err := a.client.call("GET", "status", nil, &now); err != nil || now.Usage == nil {
		return err
	}
	fmt.Fprintln(a.out, "\nRight now")
	table := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "\tPROCESSOR\tMEMORY\tSTORAGE")
	for _, part := range now.Usage.Parts {
		name := map[string]string{"site": "website", "domain": "tunnel of your own domain", "admin": "admin page", "shared": "shared by all"}[part.Kind]
		if part.Site != nil {
			for _, site := range now.Sites {
				if site.ID == *part.Site {
					name = site.Name
				}
			}
		}
		fmt.Fprintf(table, "%s\t%s\t%s\t%s\n", oneLine(name), percent(part.CPUPercent), size(part.MemoryBytes), size(part.DiskBytes))
	}
	u := now.Usage
	fmt.Fprintf(table, "all\t%s\t%s\t%s\n", percent(&u.CPUPercent), size(&u.MemoryBytes), size(&u.DiskBytes))
	return table.Flush()
}

func (a *app) clearStats(words []string) error {
	path, what := "stats", "all websites and of the app"
	if len(words) == 1 {
		site, err := a.find(words[0])
		if err != nil {
			return err
		}
		path, what = "sites/"+site.ID+"/stats", site.label()
	}
	if err := a.confirm("Delete the statistics of " + what + " on " + a.client.name() + "?"); err != nil {
		return err
	}
	if _, err := a.client.call("DELETE", path, nil, nil); err != nil {
		return tooOld(err)
	}
	fmt.Fprintln(a.err, "Deleted.")
	return nil
}

// tooOld explains why a phone doesn't know something that this program does.
func tooOld(err error) error {
	var said *apiError
	if errors.As(err, &said) && (strings.HasPrefix(said.message, "There is nothing at this address") || strings.HasPrefix(said.message, "Use POST")) {
		return errors.New("the app on the phone is too old for this. Update it with ldh update")
	}
	return err
}

// Numbers as people read them.

func short(value float64) string {
	if value < 99.95 {
		return strings.TrimSuffix(fmt.Sprintf("%.1f", value), ".0")
	}
	return fmt.Sprintf("%.0f", value)
}

func count(value int64) string {
	switch {
	case value < 1000:
		return fmt.Sprint(value)
	case value < 1_000_000:
		return fmt.Sprintf("%d,%03d", value/1000, value%1000)
	default:
		return short(float64(value)/1e6) + "M"
	}
}

func size(value *int64) string {
	switch {
	case value == nil:
		return "-"
	case *value < 1000:
		return fmt.Sprintf("%d B", *value)
	case *value < 1_000_000:
		return short(float64(*value)/1e3) + " kB"
	case *value < 1_000_000_000:
		return short(float64(*value)/1e6) + " MB"
	default:
		return short(float64(*value)/1e9) + " GB"
	}
}

func percent(value *float64) string {
	switch {
	case value == nil:
		return "-"
	case *value > 0 && *value < 0.1:
		return "<0.1%"
	default:
		return short(*value) + "%"
	}
}

func millis(value *float64) string {
	switch {
	case value == nil:
		return "-"
	case *value < 1:
		return "<1 ms"
	case *value < 1000:
		return fmt.Sprintf("%.0f ms", *value)
	default:
		return fmt.Sprintf("%.1f s", *value/1000)
	}
}

func bytesOf(v siteVersion) string {
	if v.Bytes == nil {
		return ""
	}
	return ", " + size(v.Bytes)
}
