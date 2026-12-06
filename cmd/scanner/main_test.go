package main

import (
	"testing"

	tdns "github.com/johanix/tdns/v2"
)

// MainInit takes the default config file and the scanner's behaviour from
// what setAppDetails sets, so the two must reach the library as the
// scanner's.
func TestSetAppDetails(t *testing.T) {
	setAppDetails()

	if got := tdns.Globals.App.Type; got != tdns.AppTypeScanner {
		t.Errorf("App.Type = %v (%s), want AppTypeScanner", got, tdns.AppTypeToString[got])
	}
	if got := tdns.AppTypeToString[tdns.Globals.App.Type]; got != "scanner" {
		t.Errorf("app type string = %q, want %q", got, "scanner")
	}
	if tdns.Globals.App.Name != appName || tdns.Globals.App.Version != appVersion || tdns.Globals.App.Date != appDate {
		t.Errorf("App = %q %q %q, want %q %q %q", tdns.Globals.App.Name, tdns.Globals.App.Version,
			tdns.Globals.App.Date, appName, appVersion, appDate)
	}
	if want, got := "/etc/tdns/"+appName+".yaml", tdns.GetDefaultConfigFile(); got != want {
		t.Errorf("default config file = %q, want %q", got, want)
	}
}
