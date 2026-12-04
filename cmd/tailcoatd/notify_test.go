package main

import (
	"testing"

	"github.com/olivwebf/tailcoat/internal/alerts"
	"github.com/olivwebf/tailcoat/internal/config"
)

func TestAlertMessage(t *testing.T) {
	above := func(v float64) *float64 { return &v }
	for _, c := range []struct {
		change alerts.Change
		body   string
		urgent bool
	}{
		{alerts.Change{Rule: config.Alert{ID: "disk", Label: "A disk is nearly full", Kind: config.AlertDisk, Above: above(90)}, Fired: true, HasValue: true, Value: 93.04, Subject: "/data"},
			"/data: now 93%, above 90%.", true},
		{alerts.Change{Rule: config.Alert{ID: "disk", Label: "A disk is nearly full", Kind: config.AlertCPU, Above: above(80.5)}, Fired: true, HasValue: true, Value: 97.26},
			"Now 97.3%, above 80.5%.", true},
		{alerts.Change{Rule: config.Alert{ID: "disk", Label: "A disk is nearly full", Kind: config.AlertTemperature, Above: above(80)}, Fired: true, HasValue: true, Value: 85},
			"Now 85 °C, above 80 °C.", true},
		{alerts.Change{Rule: config.Alert{ID: "disk", Label: "A disk is nearly full", Kind: config.AlertLoad, Above: above(2)}, Fired: true, HasValue: true, Value: 2.5},
			"Now 2.5 per core, above 2 per core.", true},
		{alerts.Change{Rule: config.Alert{ID: "disk", Label: "A disk is nearly full", Kind: config.AlertService, Unit: "web.service"}, Fired: true, Subject: "web.service"},
			"Firing: web.service.", true},
		{alerts.Change{Rule: config.Alert{ID: "disk", Label: "A disk is nearly full", Kind: config.AlertDiskFailing}, Fired: true}, "Firing.", true},
		{alerts.Change{Rule: config.Alert{ID: "disk", Label: "A disk is nearly full", Kind: config.AlertDisk, Above: above(90)}, HasValue: true, Value: 50, Subject: "/data"},
			"Resolved.", false},
	} {
		m := alertMessage("atlas", c.change)
		if m.Title != "atlas: A disk is nearly full" || m.Tag != "alert-disk" || m.Body != c.body || m.Urgent != c.urgent {
			t.Errorf("%+v", m)
		}
	}
}
