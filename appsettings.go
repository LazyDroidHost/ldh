package main

import (
	"errors"
	"fmt"
	"strings"
	"text/tabwriter"
)

// The answers that a web app wants from its user. Secrets only go to the phone, and never come back.

type appSettings struct {
	Version  string
	Waiting  bool
	Settings []appSetting
}

type appSetting struct {
	Name, Label, Type                   string
	Choices                             []string
	Required, Secret, Generated, Filled bool
	Value                               *string
}

func (a *app) appSettings(words []string) error {
	site, err := a.find(words[0])
	if err != nil {
		return err
	}
	if site.AppSettings == nil {
		return fmt.Errorf("%s has no web app with settings", site.label())
	}
	known := map[string]appSetting{}
	for _, one := range site.AppSettings.Settings {
		known[one.Name] = one
	}
	changes := map[string]any{}
	for _, word := range words[1:] {
		name, value, given := strings.Cut(word, "=")
		one, ok := known[strings.ToUpper(name)]
		switch {
		case !ok:
			return fmt.Errorf("this web app has no setting %q. See ldh app-settings %s", name, words[0])
		case given && value == "":
			changes[one.Name] = nil
		case given && one.Secret:
			// It would stay in the history of the terminal, and everybody on this computer could see it.
			return fmt.Errorf("%s is secret. Leave out the value, and ldh asks for it: ldh app-settings %s %s", oneLine(one.Name), words[0], oneLine(one.Name))
		case given:
			changes[one.Name] = value
		case one.Secret:
			text, err := a.secret(oneLine(one.Label) + ": ")
			if err != nil {
				return err
			}
			if text == "" {
				return errors.New("nothing changed")
			}
			changes[one.Name] = text
		default:
			return fmt.Errorf("%q needs a value, like %s=text", name, oneLine(one.Name))
		}
	}
	if len(changes) > 0 {
		if _, err := a.client.call("PATCH", "sites/"+site.ID+"/app-settings", changes, &site); err != nil {
			return err
		}
		fmt.Fprintln(a.err, "Saved.")
		if site.AppSettings == nil {
			return nil
		}
	}
	if a.json {
		answer, err := a.client.call("GET", "sites/"+site.ID, nil, nil)
		a.raw(answer)
		return err
	}
	table := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
	for _, one := range site.AppSettings.Settings {
		value := "-"
		switch {
		case one.Secret && one.Filled:
			value = "(secret, saved)"
		case one.Value != nil:
			value = *one.Value
		case one.Required:
			value = "(needed)"
		}
		about := one.Label
		if len(one.Choices) > 0 {
			about += " [" + strings.Join(one.Choices, ", ") + "]"
		}
		fmt.Fprintf(table, "%s\t%s\t%s\n", oneLine(one.Name), oneLine(value), oneLine(about))
	}
	if err := table.Flush(); err != nil {
		return err
	}
	if site.AppSettings.Waiting {
		fmt.Fprintf(a.err, "%s goes live once all that is needed is filled in.\n", oneLine(site.AppSettings.Version))
	}
	return nil
}
