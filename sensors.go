// SPDX-License-Identifier: MIT

package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Sensors samples hwmon. Sensors produce no kernel events: the driver only
// reads the register when someone opens the sysfs file, so temperature has to
// be polled from userspace.
//
// Thresholds come from the driver's own tempN_crit/tempN_max when present,
// otherwise from per-chip defaults.
type Sensors struct {
	thr   map[string]limits // thresholds, read once per sensor
	state map[string]int    // 0 normal, 1 hot, 2 critical
	alarm map[string]bool
	fan0  map[string]bool
	hyst  float64
}

func NewSensors() *Sensors {
	return &Sensors{thr: map[string]limits{}, state: map[string]int{}, alarm: map[string]bool{},
		fan0: map[string]bool{}, hyst: 3}
}

// Defaults for chips that do not export thresholds (°C).
var chipDefaults = map[string][2]float64{
	"k10temp":  {85, 95}, // AMD Zen: Tctl, typical Tjmax 95 °C
	"zenpower": {85, 95},
	"coretemp": {85, 100},
}

type limits struct {
	warn, crit float64
	ok         bool
}

// Reading tempN_max/tempN_crit on NVMe sends a Get Features command to the
// SSD; some firmwares reject it for secondary sensors (EIO plus an NVMe error
// in the log). Thresholds do not change, so they are read only once.
func (s *Sensors) limitsFor(chip, base string) limits {
	if l, ok := s.thr[base]; ok {
		return l
	}
	max, hasMax := readMilli(base + "_max")
	crit, hasCrit := readMilli(base + "_crit")
	var l limits
	l.warn, l.crit, l.ok = thresholds(chip, max, crit, hasMax, hasCrit)
	s.thr[base] = l
	return l
}

func readMilli(path string) (float64, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return 0, false
	}
	return float64(v) / 1000, true
}

func plausible(t float64) bool { return t > 20 && t < 150 }

// thresholds returns (warn, crit); ok=false when there is no reference.
func thresholds(chip string, max, crit float64, hasMax, hasCrit bool) (float64, float64, bool) {
	hasMax = hasMax && plausible(max)
	hasCrit = hasCrit && plausible(crit)
	switch {
	case hasCrit && hasMax:
		return min(max, crit-10), crit, true
	case hasCrit:
		return crit - 10, crit, true
	case hasMax:
		return max - 5, max + 5, true
	}
	if d, ok := chipDefaults[chip]; ok {
		return d[0], d[1], true
	}
	return 0, 0, false
}

// nextLevel applies hysteresis so that a value hovering around a threshold
// does not produce a flood of alerts.
func nextLevel(cur int, t, warn, crit, hyst float64) int {
	switch {
	case t >= crit:
		return 2
	case t >= warn:
		if cur == 2 && t > crit-hyst {
			return 2
		}
		return 1
	case cur >= 1 && t > warn-hyst:
		return 1
	}
	return 0
}

func (s *Sensors) Poll(emit func(func() *Alert)) {
	now := time.Now()
	hwmons, _ := filepath.Glob("/sys/class/hwmon/hwmon*")
	for _, h := range hwmons {
		nb, err := os.ReadFile(filepath.Join(h, "name"))
		if err != nil {
			continue
		}
		chip := strings.TrimSpace(string(nb))
		var hottest float64
		var hotLimit float64 = 1e9

		inputs, _ := filepath.Glob(filepath.Join(h, "temp*_input"))
		for _, in := range inputs {
			base := strings.TrimSuffix(in, "_input")
			t, ok := readMilli(in)
			if !ok || !plausible(t) {
				continue
			}
			lim := s.limitsFor(chip, base)
			if !lim.ok {
				continue
			}
			label := filepath.Base(base)
			if lb, err := os.ReadFile(base + "_label"); err == nil {
				label = strings.TrimSpace(string(lb))
			}
			if t > hottest {
				hottest, hotLimit = t, lim.warn
			}
			key := h + "/" + filepath.Base(base)
			prev := s.state[key]
			lvl := nextLevel(prev, t, lim.warn, lim.crit, s.hyst)
			s.state[key] = lvl
			if lvl == prev {
				continue
			}
			emit(func() *Alert {
				a := &Alert{Time: now, Cat: "temperature", Dev: chip + " " + label}
				switch lvl {
				case 2:
					a.Sev, a.Title = SevCrit, T("CRITICAL temperature: %.1f°C", t)
				case 1:
					a.Sev, a.Title = SevWarn, T("High temperature: %.1f°C", t)
				default:
					a.Sev, a.Title = SevNotice, T("Temperature back to normal: %.1f°C", t)
				}
				a.Detail = T("warning threshold %.1f°C, critical %.1f°C", lim.warn, lim.crit)
				return a
			})
		}

		// Alarms latched by the chip itself (tempN_alarm, inN_alarm, fanN_alarm...).
		alarms, _ := filepath.Glob(filepath.Join(h, "*_alarm"))
		for _, f := range alarms {
			v, ok := readMilli(f)
			on := ok && v != 0
			if on && !s.alarm[f] {
				emit(func() *Alert {
					return &Alert{Time: now, Sev: SevCrit, Cat: "sensor", Dev: chip + " " + filepath.Base(f),
						Title: T("Hardware alarm raised by the monitoring chip")}
				})
			}
			s.alarm[f] = on
		}

		// Fan stopped while the chip is hot. Cards with a "zero RPM" mode
		// stop the fan at low load, so this only counts near the threshold.
		fans, _ := filepath.Glob(filepath.Join(h, "fan*_input"))
		for _, f := range fans {
			rpm, ok := readMilli(f)
			stopped := ok && rpm == 0 && hottest >= hotLimit-15
			if stopped && !s.fan0[f] {
				temp := hottest
				emit(func() *Alert {
					return &Alert{Time: now, Sev: SevCrit, Cat: "fan", Dev: chip + " " + filepath.Base(f),
						Title: T("Fan STOPPED with the chip at %.1f°C", temp)}
				})
			}
			s.fan0[f] = stopped
		}
	}
}
