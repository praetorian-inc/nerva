package runner

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRecordedBannerCLI(t *testing.T) {
	// The real entry point can call os.Exit, and its Cobra flags are global.
	// Give each invocation the same clean process it gets from a shell.
	if os.Getenv("NERVA_RECORDED_BANNER_TEST_CLI") == "1" {
		os.Args = append([]string{"nerva"}, os.Args[3:]...)
		Execute()
		os.Exit(0)
	}
	dir := filepath.Join(repoRoot(t), "testdata", "recorded-banner")
	rule := filepath.Join(dir, "example-service.json")
	positive := filepath.Join(dir, "positive.bin")
	missingFile := filepath.Join(t.TempDir(), "absent")
	negative, err := os.ReadFile(filepath.Join(dir, "negative.bin"))
	require.NoError(t, err)
	for _, tc := range []struct {
		name                  string
		args                  []string
		wantOutput, wantError string
	}{
		{"file", []string{"recorded-banner", "--rule", rule, "--banner", positive}, `{"matched":true,"product":"example-service"}`, ""},
		{"stdin", []string{"recorded-banner", "--rule", rule, "--banner", "-"}, `{"matched":false}`, ""},
		{"scan flag", []string{"recorded-banner", "--rule", rule, "--banner", positive, "--targets", "unused.invalid:1"}, "", "unknown flag: --targets"},
		{"missing banner", []string{"recorded-banner", "--rule", rule}, "", "required flag"},
		{"missing rule file", []string{"recorded-banner", "--rule", missingFile, "--banner", positive}, "", "open rule"},
		{"missing banner file", []string{"recorded-banner", "--rule", rule, "--banner", missingFile}, "", "open banner"},
		{"malformed rule file", []string{"recorded-banner", "--rule", positive, "--banner", positive}, "", "invalid recorded-banner rule"},
		{"unexpected positional", []string{"recorded-banner", "--rule", rule, "--banner", positive, "extra"}, "", "unknown command"},
		{"legacy root flags", []string{"-t", "missing-port", "--json", "--verbose"}, "invalid target: missing-port\n", "no targets to scan"},
		{"grouped root flags", []string{"-vt", "missing-port"}, "invalid target: missing-port\n", "no targets to scan"},
		{"misspelled subcommand", []string{"recorded_banner", "--verbose"}, "", `unknown command "recorded_banner"`},
		{"root help", []string{"--help"}, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"-test.run=^TestRecordedBannerCLI$", "--"}, tc.args...)
			cmd := exec.Command(os.Args[0], args...)
			cmd.Env = append(os.Environ(), "NERVA_RECORDED_BANNER_TEST_CLI=1")
			cmd.Stdin = bytes.NewReader(negative)
			if tc.name == "misspelled subcommand" {
				cmd.Stdin = bytes.NewBufferString("missing-port\n")
			}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			if tc.wantError != "" {
				require.Error(t, err)
				require.Contains(t, stderr.String(), tc.wantError)
				require.Equal(t, tc.wantOutput, string(out))
				return
			}
			require.NoError(t, err, stderr.String())
			if tc.wantOutput != "" {
				require.JSONEq(t, tc.wantOutput, string(out))
			} else {
				require.Contains(t, string(out), "--targets")
				require.Contains(t, string(out), "recorded-banner")
			}
		})
	}
}
