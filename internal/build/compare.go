package build

import (
	"errors"

	"strings"
)

// Compare orders two version stamps: -1, 0 or 1. A stamp is an optional "v",
// numbers separated by dots, an optional prerelease after "-" and optional
// build data after "+", which does not count: v1.0.0-rc.16, 1.0.3,
// 20261205.0001. Numbers compare as numbers, a missing one is 0, and a
// prerelease comes before its release, with its parts compared as in
// semantic versioning: numbers as numbers, below words, words as text.
func Compare(a, b string) (int, error) {
	pa, err := parseStamp(a)
	if err != nil {
		return 0, err
	}
	pb, err := parseStamp(b)
	if err != nil {
		return 0, err
	}
	for i := 0; i < len(pa.nums) || i < len(pb.nums); i++ {
		if c := cmpNum(at(pa.nums, i), at(pb.nums, i)); c != 0 {
			return c, nil
		}
	}
	switch {
	case len(pa.pre) == 0 && len(pb.pre) == 0:
		return 0, nil
	case len(pa.pre) == 0:
		return 1, nil
	case len(pb.pre) == 0:
		return -1, nil
	}
	for i := 0; i < len(pa.pre) && i < len(pb.pre); i++ {
		if c := cmpIdent(pa.pre[i], pb.pre[i]); c != 0 {
			return c, nil
		}
	}
	return cmpInt(len(pa.pre), len(pb.pre)), nil
}

type stamp struct {
	nums []string // digits, leading zeros removed
	pre  []string
}

var errStamp = errors.New("not a version stamp")

func parseStamp(s string) (stamp, error) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	s, _, _ = strings.Cut(s, "+")
	main, pre, hasPre := strings.Cut(s, "-")
	var st stamp
	for _, n := range strings.Split(main, ".") {
		if !digits(n) {
			return stamp{}, errStamp
		}
		st.nums = append(st.nums, strings.TrimLeft(n, "0"))
	}
	if hasPre {
		for _, p := range strings.Split(pre, ".") {
			if p == "" {
				return stamp{}, errStamp
			}
			for _, c := range []byte(p) {
				if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-') {
					return stamp{}, errStamp
				}
			}
			st.pre = append(st.pre, p)
		}
	}
	return st, nil
}

func digits(s string) bool {
	if s == "" || len(s) > 20 {
		return false
	}
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func at(list []string, i int) string {
	if i < len(list) {
		return list[i]
	}
	return ""
}

// cmpNum compares two digit strings without leading zeros.
func cmpNum(a, b string) int {
	if c := cmpInt(len(a), len(b)); c != 0 {
		return c
	}
	return strings.Compare(a, b)
}

func cmpIdent(a, b string) int {
	an, bn := digits(a), digits(b)
	switch {
	case an && bn:
		return cmpNum(strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0"))
	case an:
		return -1
	case bn:
		return 1
	}
	return strings.Compare(a, b)
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}
