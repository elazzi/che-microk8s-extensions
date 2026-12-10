// SPDX-License-Identifier: EPL-2.0

package lifecycle

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// CronSpec is a parsed 5-field standard cron schedule (minute, hour, day-of-month,
// month, day-of-week).
type CronSpec struct {
	Raw      string
	Minutes  map[int]struct{}
	Hours    map[int]struct{}
	DOMs     map[int]struct{}
	Months   map[int]struct{}
	DOWs     map[int]struct{}
	domWild  bool
	dowWild  bool
}

// ParseCron parses a standard 5-field cron expression (e.g. "0 8 * * 1-5" or "*/15 * * * *").
func ParseCron(expr string) (*CronSpec, error) {
	fields := strings.Fields(strings.TrimSpace(expr))
	if len(fields) != 5 {
		return nil, fmt.Errorf("cron expression %q must have exactly 5 fields (minute hour dom month dow)", expr)
	}

	minutes, err := parseCronField(fields[0], 0, 59)
	if err != nil {
		return nil, fmt.Errorf("cron minute field %q: %w", fields[0], err)
	}
	hours, err := parseCronField(fields[1], 0, 23)
	if err != nil {
		return nil, fmt.Errorf("cron hour field %q: %w", fields[1], err)
	}
	doms, err := parseCronField(fields[2], 1, 31)
	if err != nil {
		return nil, fmt.Errorf("cron day-of-month field %q: %w", fields[2], err)
	}
	months, err := parseCronField(fields[3], 1, 12)
	if err != nil {
		return nil, fmt.Errorf("cron month field %q: %w", fields[3], err)
	}
	dows, err := parseCronField(fields[4], 0, 7)
	if err != nil {
		return nil, fmt.Errorf("cron day-of-week field %q: %w", fields[4], err)
	}
	// Normalize Sunday=7 to 0 to match time.Weekday.
	if _, ok := dows[7]; ok {
		dows[0] = struct{}{}
		delete(dows, 7)
	}

	return &CronSpec{
		Raw:     expr,
		Minutes: minutes,
		Hours:   hours,
		DOMs:    doms,
		Months:  months,
		DOWs:    dows,
		domWild: fields[2] == "*",
		dowWild: fields[4] == "*",
	}, nil
}

// Matches reports whether timestamp t satisfies the cron schedule.
func (c *CronSpec) Matches(t time.Time) bool {
	if c == nil {
		return false
	}
	if _, ok := c.Minutes[t.Minute()]; !ok {
		return false
	}
	if _, ok := c.Hours[t.Hour()]; !ok {
		return false
	}
	if _, ok := c.Months[int(t.Month())]; !ok {
		return false
	}

	_, domMatch := c.DOMs[t.Day()]
	_, dowMatch := c.DOWs[int(t.Weekday())]

	// Standard Vixie cron semantics: if both DOM and DOW are restricted, either matching triggers.
	if !c.domWild && !c.dowWild {
		return domMatch || dowMatch
	}
	return domMatch && dowMatch
}

func parseCronField(field string, minVal, maxVal int) (map[int]struct{}, error) {
	result := make(map[int]struct{})
	for _, part := range strings.Split(field, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("empty list entry")
		}

		step := 1
		rangeExpr := part
		if strings.Contains(part, "/") {
			pieces := strings.Split(part, "/")
			if len(pieces) != 2 {
				return nil, fmt.Errorf("invalid step expression %q", part)
			}
			s, err := strconv.Atoi(pieces[1])
			if err != nil || s <= 0 {
				return nil, fmt.Errorf("invalid step value %q", pieces[1])
			}
			step = s
			rangeExpr = pieces[0]
		}

		var start, end int
		switch {
		case rangeExpr == "*":
			start, end = minVal, maxVal
		case strings.Contains(rangeExpr, "-"):
			bounds := strings.Split(rangeExpr, "-")
			if len(bounds) != 2 {
				return nil, fmt.Errorf("invalid range %q", rangeExpr)
			}
			a, err := strconv.Atoi(bounds[0])
			if err != nil {
				return nil, fmt.Errorf("invalid range start %q", bounds[0])
			}
			b, err := strconv.Atoi(bounds[1])
			if err != nil {
				return nil, fmt.Errorf("invalid range end %q", bounds[1])
			}
			if a > b || a < minVal || b > maxVal {
				return nil, fmt.Errorf("range %d-%d out of bounds [%d,%d]", a, b, minVal, maxVal)
			}
			start, end = a, b
		default:
			v, err := strconv.Atoi(rangeExpr)
			if err != nil {
				return nil, fmt.Errorf("invalid value %q", rangeExpr)
			}
			if v < minVal || v > maxVal {
				return nil, fmt.Errorf("value %d out of bounds [%d,%d]", v, minVal, maxVal)
			}
			start = v
			if strings.Contains(part, "/") {
				end = maxVal
			} else {
				end = v
			}
		}

		for v := start; v <= end; v += step {
			result[v] = struct{}{}
		}
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("no values matched")
	}
	return result, nil
}
