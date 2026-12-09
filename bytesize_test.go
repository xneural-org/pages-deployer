package main

import "testing"

func TestByteSize(t *testing.T) {
	valid := map[string]int64{
		"0":       0,
		"1234":    1234,
		"1234B":   1234,
		"512MiB":  512 << 20,
		"2GiB":    2 << 30,
		"1 TiB":   1 << 40,
		"64KiB":   64 << 10,
		"500MB":   500_000_000,
		"2GB":     2_000_000_000,
		"10kB":    10_000,
		"10KB":    10_000,
		" 3MiB ":  3 << 20,
		"8388607": 8388607,
	}
	for in, want := range valid {
		var b byteSize
		if err := b.Set(in); err != nil || int64(b) != want {
			t.Errorf("%q: got %d, %v, want %d", in, b, err, want)
		}
		// What String writes, Set reads back.
		var again byteSize
		if err := again.Set(b.String()); err != nil || again != b {
			t.Errorf("%q: String %q reads back as %d, %v", in, b.String(), again, err)
		}
	}
	for _, in := range []string{"", "MiB", "1.5GiB", "-1MiB", "1mib", "1M", "1 Gi", "9999999999GiB", "0x10"} {
		var b byteSize
		if err := b.Set(in); err == nil {
			t.Errorf("%q: accepted as %d", in, b)
		}
	}
	for size, want := range map[byteSize]string{512 << 20: "512MiB", 2 << 30: "2GiB", 500_000_000: "500MB", 1234: "1234B", 0: "0B"} {
		if got := size.String(); got != want {
			t.Errorf("%d: got %q, want %q", int64(size), got, want)
		}
	}
}
