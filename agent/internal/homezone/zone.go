// Package homezone holds the console home time zone shared by every package.
package homezone

import (
	"time"
	_ "time/tzdata"
)

// Zone is America/Chicago including daylight saving. The tzdata import embeds
// the zone database so the router needs no zoneinfo package; the fixed fallback
// keeps formatting alive if the embedded load ever fails.
var Zone = func() *time.Location {
	if loc, err := time.LoadLocation("America/Chicago"); err == nil {
		return loc
	}
	return time.FixedZone("CST", -6*3600)
}()
