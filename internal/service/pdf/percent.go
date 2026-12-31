// SPDX-License-Identifier: MIT

package pdf

import (
	"math"
	"strconv"
	"strings"
)

func probabilityPercent(score float64) string {
	// Correct for scaling error without crossing the original score.
	hundredths := math.Floor(math.Nextafter(score*10000, math.Inf(1)))
	if hundredths/10000 > score {
		hundredths--
	}
	value := hundredths / 100
	if value == 0 && score > 0 {
		twoDigits := math.Pow(10, 1-math.Floor(math.Log10(score*100)))
		return strconv.FormatFloat(math.Floor(score*100*twoDigits)/twoDigits, 'f', -1, 64) + "%"
	}
	return strings.TrimRight(strings.TrimRight(strconv.FormatFloat(value, 'f', 2, 64), "0"), ".") + "%"
}
