package main

import (
	"errors"
	"math"
	"strconv"
	"strings"
)

// byteSize is a flag for a number of bytes, written with a unit: 512MiB, 2GiB, 500MB. A number
// without a unit is a number of bytes.
type byteSize int64

const (
	B   byteSize = 1
	KiB          = 1024 * B
	MiB          = 1024 * KiB
	GiB          = 1024 * MiB
	TiB          = 1024 * GiB
	kB           = 1000 * B
	MB           = 1000 * kB
	GB           = 1000 * MB
	TB           = 1000 * GB
)

// byteUnits runs from the largest unit to the smallest, binary before decimal, so String picks the
// largest unit that divides a size. That order also puts each unit before any unit that is a
// suffix of it, which Set relies on.
var byteUnits = []struct {
	suffix string
	factor byteSize
}{
	{"TiB", TiB}, {"GiB", GiB}, {"MiB", MiB}, {"KiB", KiB},
	{"TB", TB}, {"GB", GB}, {"MB", MB}, {"kB", kB}, {"KB", kB},
	{"B", B},
}

func (b *byteSize) Set(v string) error {
	number, factor := strings.TrimSpace(v), B
	for _, unit := range byteUnits {
		if rest, ok := strings.CutSuffix(number, unit.suffix); ok {
			number, factor = strings.TrimSpace(rest), unit.factor
			break
		}
	}
	n, err := strconv.ParseInt(number, 10, 64)
	if err != nil || n < 0 {
		return errors.New("want a whole number of bytes with an optional unit: B, kB, MB, GB, TB, KiB, MiB, GiB or TiB")
	}
	if n > math.MaxInt64/int64(factor) {
		return errors.New("size is too large")
	}
	*b = byteSize(n) * factor
	return nil
}

// String writes the size with the largest unit that divides it, so Set reads it back unchanged.
func (b *byteSize) String() string {
	n := *b
	for _, unit := range byteUnits {
		if n != 0 && n%unit.factor == 0 {
			return strconv.FormatInt(int64(n/unit.factor), 10) + unit.suffix
		}
	}
	return strconv.FormatInt(int64(n), 10) + "B"
}
