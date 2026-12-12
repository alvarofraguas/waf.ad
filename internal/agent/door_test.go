package agent

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	cases "web-edge-agent/internal/case"
)

// The operator pipe of a port's front door is accepted from the account of
// that port's service and from LocalSystem, and from nobody else.
func TestDoorServer(t *testing.T) {
	own, err := ServiceSID("wea-frontdoor-443")
	if err != nil {
		t.Fatal(err)
	}
	other, _ := ServiceSID("wea-frontdoor-8443")
	for sid, ok := range map[string]bool{
		own:                  true,
		strings.ToLower(own): true,
		sidLocalSystem:       true,
		other:                false,
		"S-1-5-82-3006700770-424185619-1745488364-794895919-4004696415": false, // an application pool
		"S-1-5-20":     false, // NetworkService
		"S-1-5-32-544": false,
		"S-1-1-0":      false,
		"":             false,
	} {
		err := doorServer(sid, 443)
		if (err == nil) != ok {
			t.Errorf("doorServer(%q, 443) = %v", sid, err)
		}
		if err != nil && !errors.Is(err, errDoorServer) {
			t.Errorf("doorServer(%q, 443): %v is not errDoorServer", sid, err)
		}
	}
	if doorService(443) != "wea-frontdoor-443" {
		t.Fatalf("doorService = %q", doorService(443))
	}
}

// An entry that another program serves is one needs_help case for the
// site, however often it is met; any other failure of the entry is none.
func TestDoorServerIsNeedsHelp(t *testing.T) {
	f := newContain(t, "windows", nil)
	site := f.a.cfg.Sites[0]
	if err := f.a.doorAnswered(site, nil); err != nil {
		t.Fatal(err)
	}
	if err := f.a.doorAnswered(site, errors.New("the pipe is not there")); err == nil {
		t.Fatal("an error was dropped")
	}
	if _, found := f.a.Book().ByKey("door-entry:" + site.Name); found {
		t.Fatal("a case for a front door that is only down")
	}
	served := fmt.Errorf("site %s: the front door's operator entry: %w", site.Name, doorServer("S-1-5-20", site.Port))
	for i := 0; i < 2; i++ {
		if err := f.a.doorAnswered(site, served); !errors.Is(err, errDoorServer) {
			t.Fatalf("the error was changed: %v", err)
		}
	}
	c, found := f.a.Book().ByKey("door-entry:" + site.Name)
	if !found || c.State != cases.NeedsHelp || c.Rule != RuleIntegrity {
		t.Fatalf("case %+v, %v", c, found)
	}
	n := 0
	for _, c := range f.a.Book().List() {
		if c.Key == "door-entry:"+site.Name {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d cases for one entry", n)
	}
}
