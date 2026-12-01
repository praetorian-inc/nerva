// Copyright 2022 Praetorian Security, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package runner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// resetRootCommand restores the package-level CLI state that a call to
// rootCmd.Execute mutates, so tests that drive the real command do not leak
// flag values into each other.
func resetRootCommand(t *testing.T) {
	t.Helper()
	savedConfig := config
	savedInput := inputFile
	t.Cleanup(func() {
		config = savedConfig
		inputFile = savedInput
		for _, name := range []string{"state-file", "resume", "json", "output"} {
			if f := rootCmd.Flags().Lookup(name); f != nil {
				_ = f.Value.Set(f.DefValue)
				f.Changed = false
			}
		}
		rootCmd.SetArgs(nil)
	})
}

func TestRootCommand_RegistersResumeFlags(t *testing.T) {
	for _, tc := range []struct {
		name     string
		flagType string
		defValue string
	}{
		{name: "state-file", flagType: "string", defValue: ""},
		{name: "resume", flagType: "bool", defValue: "false"},
		{name: "auto-save", flagType: "int", defValue: "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := rootCmd.Flags().Lookup(tc.name)
			require.NotNilf(t, f, "--%s must be registered on the root command", tc.name)
			assert.Equal(t, tc.flagType, f.Value.Type())
			assert.Equal(t, tc.defValue, f.DefValue)
		})
	}
}

// TestRootCommand_ResumeFromStateFile drives the real cobra command the way
// the "Resume with: nerva --resume --state-file <file>" hint tells users to.
// A state file whose targets are all completed must reproduce its saved
// results in the output.
func TestRootCommand_ResumeFromStateFile(t *testing.T) {
	resetRootCommand(t)

	dir := t.TempDir()
	stateFile := filepath.Join(dir, "scan.state.json")
	outFile := filepath.Join(dir, "out.jsonl")

	saved := plugins.Service{
		IP:        "192.0.2.10",
		Port:      22,
		Protocol:  "ssh",
		Transport: "tcp",
		Raw:       json.RawMessage(`{}`),
	}
	state := &ScanState{
		Version:   CurrentStateVersion,
		CreatedAt: time.Now().UTC(),
		Config:    StateConfig{TimeoutMs: 2000, Workers: 50},
		Targets: StateTargets{
			OriginalCount: 1,
			Completed:     []string{"192.0.2.10:22"},
		},
		Results: []plugins.Service{saved},
	}
	require.NoError(t, SaveState(stateFile, state))

	rootCmd.SetArgs([]string{"--resume", "--state-file", stateFile, "--json", "-o", outFile})
	require.NoError(t, rootCmd.Execute())

	out, err := os.ReadFile(outFile)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	require.Len(t, lines, 1, "the one saved result should be reported: %q", out)

	var got plugins.Service
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &got))
	assert.Equal(t, saved.IP, got.IP)
	assert.Equal(t, saved.Port, got.Port)
	assert.Equal(t, saved.Protocol, got.Protocol)
}

func TestRootCommand_ResumeRequiresStateFile(t *testing.T) {
	resetRootCommand(t)

	rootCmd.SetArgs([]string{"--resume"})
	err := rootCmd.Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--resume requires --state-file")
}
