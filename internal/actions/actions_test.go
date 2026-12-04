package actions

import (
	"testing"

	"github.com/olivwebf/tailcoat/internal/config"
)

func TestVerbAndList(t *testing.T) {
	want := map[string]string{
		config.KindRestart: "restart", config.KindStart: "start",
		config.KindStop: "stop", config.KindReload: "reload",
	}
	for kind, verb := range want {
		if got, ok := Verb(kind); !ok || got != verb {
			t.Errorf("Verb(%q) = %q, %v", kind, got, ok)
		}
	}
	for _, kind := range []string{"", "shell.exec", "systemd.poweroff", "systemd.restart ", "SYSTEMD.RESTART"} {
		if verb, ok := Verb(kind); ok {
			t.Errorf("Verb(%q) = %q; unknown kinds must be refused", kind, verb)
		}
	}

	list := List([]config.Action{{ID: "a", Label: "A", Kind: config.KindRestart, Unit: "a.service"}})
	if len(list) != 1 || list[0] != (Info{ID: "a", Label: "A", Kind: config.KindRestart, Unit: "a.service"}) {
		t.Errorf("list = %+v", list)
	}
	if List(nil) == nil {
		t.Error("an empty list must encode as [], not null")
	}
}
