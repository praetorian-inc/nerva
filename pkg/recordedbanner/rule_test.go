package recordedbanner_test

import (
	"strings"
	"testing"

	"github.com/praetorian-inc/nerva/pkg/recordedbanner"
	"github.com/stretchr/testify/require"
)

const validRule = `{"schema_version":1,"product":"example-service","contains":["Example/","ready"]}`

func TestRecordedBannerParseRejectsInvalidRules(t *testing.T) {
	for name, rule := range map[string]string{
		"null rule":                     "null",
		"null literal":                  strings.Replace(validRule, `"ready"`, "null", 1),
		"leading hyphen":                strings.Replace(validRule, "example-service", "-service", 1),
		"product exceeds 64 characters": strings.Replace(validRule, "example-service", strings.Repeat("a", 65), 1),
		"unknown field":                 strings.Replace(validRule, "{", `{"pattern":"x",`, 1),
		"duplicate field":               strings.Replace(validRule, "{", `{"product":"other",`, 1),
		"wrong case":                    strings.Replace(validRule, "product", "Product", 1),
		"trailing value":                validRule + "{}",
		"invalid UTF-8":                 strings.Replace(validRule, "ready", "\xff", 1),
		"unknown version":               strings.Replace(validRule, ":1", ":2", 1),
		"missing version":               strings.Replace(validRule, `"schema_version":1,`, "", 1),
		"unsafe product":                strings.Replace(validRule, "example-service", "../service", 1),
		"empty markers":                 strings.Replace(validRule, `"Example/","ready"`, "", 1),
		"duplicate marker":              strings.Replace(validRule, "ready", "Example/", 1),
		"blank literal":                 strings.Replace(validRule, "ready", "  ", 1),
		"wide literal":                  strings.Replace(validRule, "ready", strings.Repeat("é", 129), 1),
		"too many literals":             `{"schema_version":1,"product":"p","contains":["a","b","c","d","e","f","g","h","i","j","k","l","m","n","o","p","q"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := recordedbanner.Parse(strings.NewReader(rule))
			require.Error(t, err)
		})
	}
}

func TestRecordedBannerAcceptsInclusiveFieldLimits(t *testing.T) {
	for name, rule := range map[string]string{
		"64 character product": strings.Replace(validRule, "example-service", strings.Repeat("a", 64), 1),
		"256 byte literal":     strings.Replace(validRule, "ready", strings.Repeat("é", 128), 1),
		"16 literals":          `{"schema_version":1,"product":"p","contains":["a","b","c","d","e","f","g","h","i","j","k","l","m","n","o","p"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := recordedbanner.Parse(strings.NewReader(rule))
			require.NoError(t, err)
		})
	}
}

func TestRecordedBannerMatch(t *testing.T) {
	rule, err := recordedbanner.Parse(strings.NewReader(validRule))
	require.NoError(t, err)
	for _, tc := range []struct {
		name, banner string
		want         recordedbanner.Result
	}{
		{"binary reversed literals", "\xffready\x00Example/\xfe", recordedbanner.Result{Matched: true, Product: "example-service"}},
		{"missing product literal", "Other/1.0 ready", recordedbanner.Result{}},
		{"missing state literal", "Example/1.0 starting", recordedbanner.Result{}},
		{"case sensitive", "example/1.0 ready", recordedbanner.Result{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := rule.Match(strings.NewReader(tc.banner))
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestRecordedBannerUninitializedRule(t *testing.T) {
	for name, rule := range map[string]*recordedbanner.Rule{"nil": nil, "zero": {}} {
		t.Run(name, func(t *testing.T) {
			result, err := rule.Match(strings.NewReader("ready"))
			require.Error(t, err)
			require.Equal(t, recordedbanner.Result{}, result)
		})
	}
}

func TestRecordedBannerLiteralMetacharacters(t *testing.T) {
	rule, err := recordedbanner.Parse(strings.NewReader(`{"schema_version":1,"product":"example-service","contains":["v[0-9]","build*"]}`))
	require.NoError(t, err)
	for _, tc := range []struct {
		name, banner string
		matches      bool
	}{
		{"literal punctuation", "v[0-9] build*", true},
		{"regex expansion", "v7 build*", false},
		{"wildcard expansion", "v[0-9] build123", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := rule.Match(strings.NewReader(tc.banner))
			require.NoError(t, err)
			require.Equal(t, tc.matches, result.Matched)
		})
	}
}

func TestRecordedBannerInputBounds(t *testing.T) {
	ruleText := validRule + strings.Repeat(" ", (16<<10)-len(validRule))
	rule, err := recordedbanner.Parse(strings.NewReader(ruleText))
	require.NoError(t, err)
	_, err = recordedbanner.Parse(strings.NewReader(ruleText + " "))
	require.Error(t, err)

	const markers = "Example/ ready"
	banner := strings.Repeat("x", (1<<20)-len(markers)) + markers
	got, err := rule.Match(strings.NewReader(banner))
	require.NoError(t, err)
	require.True(t, got.Matched)
	_, err = rule.Match(strings.NewReader(banner + "x"))
	require.Error(t, err)
}
