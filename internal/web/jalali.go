package web

import (
	"fmt"
	"time"

	_ "time/tzdata" // Asia/Tehran must resolve on minimal hosts too
)

// tehranLoc is the one timezone every buyer-facing date uses
// (portal, bot, mini-app): expiry shown in UTC or device time made
// the same subscription end on different days per surface.
var tehranLoc = func() *time.Location {
	loc, err := time.LoadLocation("Asia/Tehran")
	if err != nil {
		return time.FixedZone("IRST", 3*3600+1800)
	}
	return loc
}()

// gregorianToJalali converts a Gregorian date to Jalali
// (arithmetic calendar, 33-year cycle approximation used by the
// standard jalaali algorithm).
func gregorianToJalali(gy, gm, gd int) (int, int, int) {
	gdm := []int{0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334}
	gy2 := gy
	if gm > 2 {
		gy2++
	}
	days := 355666 + 365*gy + (gy2+3)/4 - (gy2+99)/100 + (gy2+399)/400 + gd + gdm[gm-1]
	jy := -1595 + 33*(days/12053)
	days %= 12053
	jy += 4 * (days / 1461)
	days %= 1461
	if days > 365 {
		jy += (days - 1) / 365
		days = (days - 1) % 365
	}
	var jm, jd int
	if days < 186 {
		jm = 1 + days/31
		jd = 1 + days%31
	} else {
		jm = 7 + (days-186)/30
		jd = 1 + (days-186)%30
	}
	return jy, jm, jd
}

// formatJalaliTehran renders unix as a Jalali date in Asia/Tehran.
func formatJalaliTehran(unix int64) string {
	if unix <= 0 {
		return "—"
	}
	t := time.Unix(unix, 0).In(tehranLoc)
	jy, jm, jd := gregorianToJalali(t.Year(), int(t.Month()), t.Day())
	return fmt.Sprintf("%04d/%02d/%02d", jy, jm, jd)
}

// formatDateTimeTehran renders a time for the portal: Jalali +
// Tehran clock for Persian, Gregorian + Tehran clock for English,
// so the instant named is the same on every surface.
func formatDateTimeTehran(t time.Time, fa bool) string {
	tt := t.In(tehranLoc)
	if fa {
		jy, jm, jd := gregorianToJalali(tt.Year(), int(tt.Month()), tt.Day())
		return fmt.Sprintf("%04d/%02d/%02d %02d:%02d", jy, jm, jd, tt.Hour(), tt.Minute())
	}
	return tt.Format("2006-01-02 15:04")
}

// formatBytesUnit scales a byte count to a human unit instead of
// always printing MB (a 2 TB user read "2097152.00 MB").
func formatBytesUnit(bytes uint64) string {
	const unit = 1024
	if bytes < unit {
		return fmt.Sprintf("%d B", bytes)
	}
	div, exp := int64(unit), 0
	for n := bytes / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %cB", float64(bytes)/float64(div), "KMGTPE"[exp])
}
