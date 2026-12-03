// Copyright (c) 2025 國家資通安全研究院-前瞻研究籌獲中心 National Institute of Cyber Security(RA)
// SPDX-License-Identifier: MIT
// Licensed under the MIT License. See LICENSE file in the project root for license information.

package first

import (
	"math"
	"strconv"
	"time"
)

// LEVMethod identifies the calculation used for persisted LEV values.
const LEVMethod = "nist-cswp41-eq10-v1"

// RecentLEVMethod identifies a conservative bound with an unknown first EPSS date.
const RecentLEVMethod = "epss-30d-eq10-phase-min-v1"

// RecentLEV bounds the historical Eq. 10 result when FIRST supplies a full
// recent month but the first EPSS date is unknown. One of the 30 phases
// starts the final Eq. 10 window. For each phase, retained window scores
// cannot exceed the lifetime result when omitted windows contribute zero. Take the
// smallest possible contribution; never treat consecutive forecasts as
// independent. First and AsOf describe observed coverage, not the CVE's age.
func RecentLEV(record EPSS) (HistoricalLEV, bool) {
	end, err := time.Parse(time.DateOnly, record.Date)
	if err != nil {
		return HistoricalLEV{}, false
	}
	// FIRST returns the current score and up to 30 previous daily scores.
	start := end.AddDate(0, 0, -levWindowDays)
	var scores [levWindowDays + 1]float64
	var seen [levWindowDays + 1]bool
	add := func(day, raw string) bool {
		date, err := time.Parse(time.DateOnly, day)
		if err != nil {
			return false
		}
		if date.Before(start) || date.After(end) {
			return true
		}
		i := int(date.Sub(start) / (24 * time.Hour))
		p, valid := ParseProbability(raw)
		if !valid || seen[i] && scores[i] != p {
			return false
		}
		scores[i], seen[i] = p, true
		return true
	}
	if !add(record.Date, record.EPSS) {
		return HistoricalLEV{}, false
	}
	for _, day := range record.TimeSeries {
		if !add(day.Date, day.EPSS) {
			return HistoricalLEV{}, false
		}
	}
	var logSurvival [levWindowDays]float64
	for i, p := range scores {
		if !seen[i] {
			if i == 0 { // The earliest day is optional when only 30 days are returned.
				continue
			}
			return HistoricalLEV{}, false
		}
		remaining := time.Duration(len(scores)-i) * 24 * time.Hour
		logSurvival[i%levWindowDays] += levWindowSurvival(p, remaining)
	}
	bound := 1.0
	for _, survival := range logSurvival {
		bound = min(bound, levFromSurvival(survival))
	}
	if !seen[0] {
		start = start.AddDate(0, 0, 1)
	}
	return HistoricalLEV{Score: bound, First: start.Format(time.DateOnly), AsOf: record.Date, Partial: true}, true
}

const (
	levWindowDays = 30
	levWindow     = levWindowDays * 24 * time.Hour
)

// ParseProbability distinguishes an actual zero from absent or invalid data.
func ParseProbability(raw string) (float64, bool) {
	p, err := strconv.ParseFloat(raw, 64)
	return p, err == nil && p >= 0 && p <= 1
}

// CalculateLEV implements NIST CSWP 41, equation 10. firstDate is the
// independently established first EPSS date for the CVE. assessmentDate is the
// inclusive end of the historical period. Each window requires its first day's
// EPSS score. A truncated history must not be used to infer firstDate.
func CalculateLEV(series []TimeSeries, firstDate, assessmentDate string) (float64, bool) {
	return calculateLEV(series, firstDate, assessmentDate, true)
}

func calculateAvailableLEV(series []TimeSeries, firstDate, assessmentDate string) (float64, bool) {
	return calculateLEV(series, firstDate, assessmentDate, false)
}

func calculateLEV(series []TimeSeries, firstDate, assessmentDate string, requireEveryWindow bool) (float64, bool) {
	start, errStart := time.Parse(time.DateOnly, firstDate)
	end, errEnd := time.Parse(time.DateOnly, assessmentDate)
	if errStart != nil || errEnd != nil || start.After(end) {
		return 0, false
	}

	end = end.AddDate(0, 0, 1)
	scores := make(map[string]float64, len(series))
	for _, entry := range series {
		day, err := time.Parse(time.DateOnly, entry.Date)
		if err != nil {
			return 0, false
		}
		if day.Before(start) || !day.Before(end) {
			continue
		}
		score, valid := ParseProbability(entry.EPSS)
		if old, duplicate := scores[entry.Date]; !valid || (duplicate && old != score) {
			return 0, false
		}
		scores[entry.Date] = score
	}

	logSurvival := 0.0
	for day := start; day.Before(end); day = day.Add(levWindow) {
		score, found := scores[day.Format(time.DateOnly)]
		if !found {
			if requireEveryWindow {
				return 0, false
			}
			continue
		}
		logSurvival += levWindowSurvival(score, end.Sub(day))
	}
	return levFromSurvival(logSurvival), true
}

func levWindowSurvival(score float64, remaining time.Duration) float64 {
	fraction := float64(min(remaining, levWindow)) / float64(levWindow)
	return math.Log1p(-score * fraction)
}

func levFromSurvival(logSurvival float64) float64 {
	score := -math.Expm1(logSurvival)
	if score == 1 && !math.IsInf(logSurvival, -1) {
		score = math.Nextafter(1, 0)
	}
	return score
}
