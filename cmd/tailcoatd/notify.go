package main

import (
	"strconv"

	"github.com/olivwebf/tailcoat/internal/alerts"
	"github.com/olivwebf/tailcoat/internal/config"
	"github.com/olivwebf/tailcoat/internal/push"
	"github.com/olivwebf/tailcoat/internal/sysinfo"
)

// hostname is the server's name, for the title of a notification.
func hostname(src interface{ Host() (sysinfo.Host, error) }) string {
	host, err := src.Host()
	if err != nil || host.Hostname == "" {
		return "Tailcoat"
	}
	return host.Hostname
}

// alertMessage is the notification for a rule that started or stopped
// firing. The title is the server and the rule's label; a later message
// about the same rule takes the earlier one's place on the device.
func alertMessage(host string, c alerts.Change) push.Message {
	m := push.Message{Title: host + ": " + c.Rule.Label, Tag: "alert-" + c.Rule.ID, Urgent: c.Fired}
	switch {
	case !c.Fired:
		m.Body = "Resolved."
	case c.HasValue && c.Rule.Above != nil:
		unit := alertUnit(c.Rule.Kind)
		m.Body = "Now " + figure(c.Value) + unit + ", above " + figure(*c.Rule.Above) + unit + "."
		if c.Subject != "" {
			m.Body = c.Subject + ": now " + m.Body[len("Now "):]
		}
	case c.Subject != "":
		m.Body = "Firing: " + c.Subject + "."
	default:
		m.Body = "Firing."
	}
	return m
}

// alertUnit is what a rule's threshold is measured in.
func alertUnit(kind string) string {
	switch kind {
	case config.AlertDisk, config.AlertMemory, config.AlertSwap, config.AlertCPU:
		return "%"
	case config.AlertTemperature:
		return " °C"
	case config.AlertLoad:
		return " per core"
	}
	return ""
}

// figure writes a number to one decimal place at most.
func figure(v float64) string {
	return strconv.FormatFloat(float64(int64(v*10+0.5))/10, 'f', -1, 64)
}
