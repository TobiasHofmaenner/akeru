package observe

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var (
	metricName = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*`)
	labelName  = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*`)
)

// parse reads the Prometheus text format and accepts nothing that the format only tolerates. Every metric must be one block
// of HELP, TYPE and samples. The result is indexed by name and type, for example "akeru_state gauge", and then by labels.
func parse(t *testing.T, text string) map[string]map[string]float64 {
	t.Helper()
	if !strings.HasSuffix(text, "\n") {
		t.Fatal("the last line does not end with a line break")
	}
	metrics := map[string]map[string]float64{}
	seen := map[string]bool{}
	var name, key string // of the current block; key is empty until TYPE was read
	for i, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		fail := func(why string) {
			t.Helper()
			t.Fatalf("line %d: %s: %q", i+1, why, line)
		}
		if rest, ok := strings.CutPrefix(line, "# HELP "); ok {
			var help string
			name, help, _ = strings.Cut(rest, " ")
			if metricName.FindString(name) != name || help == "" || strings.Contains(help, `\`) {
				fail("invalid HELP")
			}
			if seen[name] {
				fail("second block of the same metric")
			}
			seen[name], key = true, ""
			continue
		}
		if rest, ok := strings.CutPrefix(line, "# TYPE "); ok {
			n, kind, _ := strings.Cut(rest, " ")
			if n != name || key != "" || (kind != "counter" && kind != "gauge") {
				fail("invalid TYPE")
			}
			if (kind == "counter") != strings.HasSuffix(name, "_total") {
				fail("only counters end in _total")
			}
			key = rest
			metrics[key] = map[string]float64{}
			continue
		}
		n := metricName.FindString(line)
		if key == "" || n != name {
			fail("sample outside of the block of its metric")
		}
		// Values contain no space, labels may.
		end := strings.LastIndexByte(line, ' ')
		if end < len(n) {
			fail("no value")
		}
		labels := line[len(n):end]
		value, err := strconv.ParseFloat(line[end+1:], 64)
		if err != nil {
			fail(err.Error())
		}
		if _, err := parseLabels(labels); err != nil {
			fail(err.Error())
		}
		if _, ok := metrics[key][labels]; ok {
			fail("the same series twice")
		}
		metrics[key][labels] = value
	}
	return metrics
}

func parseLabels(s string) (map[string]string, error) {
	labels := map[string]string{}
	if s == "" {
		return labels, nil
	}
	if s[0] != '{' {
		return nil, fmt.Errorf("labels do not start with {")
	}
	for s = s[1:]; ; s = s[1:] {
		name := labelName.FindString(s)
		s = s[len(name):]
		if _, ok := labels[name]; ok || name == "" || !strings.HasPrefix(s, `="`) {
			return nil, fmt.Errorf("invalid or repeated label %q", name)
		}
		var value strings.Builder
		for s = s[2:]; s != "" && s[0] != '"'; s = s[1:] {
			if s[0] != '\\' {
				value.WriteByte(s[0])
				continue
			}
			if s = s[1:]; s == "" {
				break
			}
			switch s[0] {
			case '\\', '"':
				value.WriteByte(s[0])
			case 'n':
				value.WriteByte('\n')
			default:
				return nil, fmt.Errorf("unknown escape sequence in label %q", name)
			}
		}
		labels[name] = value.String()
		if s == `"}` {
			return labels, nil
		}
		if !strings.HasPrefix(s, `",`) {
			return nil, fmt.Errorf("label %q does not end correctly", name)
		}
		s = s[1:]
	}
}
