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

package fingerprinters

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

const (
	monaiLabelTechnology = "monai-label"

	MONAILabelCPEPrefix   = "cpe:2.3:a:monai:monai_label:"
	MONAILabelWildcardCPE = MONAILabelCPEPrefix + "*:*:*:*:*:*:*:*"
)

type MONAILabelInfoFingerprinter struct{}

type MONAILabelOpenAPIFingerprinter struct{}

type monaiLabelInfo struct {
	Name       string                     `json:"name"`
	Version    string                     `json:"version"`
	Models     map[string]json.RawMessage `json:"models"`
	Trainers   map[string]json.RawMessage `json:"trainers"`
	Strategies map[string]json.RawMessage `json:"strategies"`
	Scoring    map[string]json.RawMessage `json:"scoring"`
	TrainStats map[string]json.RawMessage `json:"train_stats"`
	Datastore  map[string]json.RawMessage `json:"datastore"`
}

type monaiLabelOpenAPISpec struct {
	Paths map[string]struct {
		Get *struct {
			Security []json.RawMessage `json:"security"`
		} `json:"get"`
	} `json:"paths"`
}

type monaiLabelInfoRoute struct {
	path         string
	authRequired bool
}

var monaiLabelBundledAppName = regexp.MustCompile(`^MONAILabel - .+ \((\d+\.\d+\.\d+)\)$`)

func init() {
	Register(&MONAILabelInfoFingerprinter{})
	Register(&MONAILabelOpenAPIFingerprinter{})
}

func (f *MONAILabelInfoFingerprinter) Name() string {
	return "monai-label"
}

func (f *MONAILabelInfoFingerprinter) ProbeEndpoint() string {
	return "/info/"
}

func (f *MONAILabelInfoFingerprinter) Match(resp *http.Response) bool {
	return isMONAILabelCandidate(resp)
}

func (f *MONAILabelInfoFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	var info monaiLabelInfo
	if err := json.Unmarshal(body, &info); err != nil || !info.hasCompleteSchema() {
		return nil, nil
	}

	info.Name = sanitizeHTTPHeaderValue(info.Name)
	info.Version = sanitizeHTTPHeaderValue(info.Version)
	version := info.verifiedProductVersion()
	return &FingerprintResult{
		Technology: monaiLabelTechnology,
		Version:    version,
		CPEs:       []string{buildMONAILabelCPE(version)},
		Metadata: map[string]any{
			"app_name":    info.Name,
			"app_version": info.Version,
		},
	}, nil
}

func (f *MONAILabelOpenAPIFingerprinter) Name() string {
	return "monai-label-openapi"
}

func (f *MONAILabelOpenAPIFingerprinter) ProbeEndpoint() string {
	return "/openapi.json"
}

func (f *MONAILabelOpenAPIFingerprinter) Match(resp *http.Response) bool {
	return isMONAILabelCandidate(resp)
}

func (f *MONAILabelOpenAPIFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	var spec monaiLabelOpenAPISpec
	if err := json.Unmarshal(body, &spec); err != nil {
		return nil, nil
	}
	route := spec.findInfoRoute()
	if route == nil {
		return nil, nil
	}

	result := &FingerprintResult{
		Technology: monaiLabelTechnology,
		CPEs:       []string{MONAILabelWildcardCPE},
	}
	// Both probes store metadata under the same technology key, so leave it to
	// the /info/ probe whenever that probe can reach the endpoint.
	if !route.reachableByInfoFingerprinter() {
		result.Metadata = map[string]any{
			"info_path":     sanitizeHTTPHeaderValue(route.path),
			"auth_required": route.authRequired,
		}
	}
	return result, nil
}

func isMONAILabelCandidate(resp *http.Response) bool {
	return resp.StatusCode == http.StatusOK &&
		strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "application/json")
}

func (i monaiLabelInfo) hasCompleteSchema() bool {
	return i.Models != nil && i.Trainers != nil && i.Strategies != nil &&
		i.Scoring != nil && i.TrainStats != nil && i.Datastore != nil
}

func (i monaiLabelInfo) verifiedProductVersion() string {
	match := monaiLabelBundledAppName.FindStringSubmatch(i.Name)
	if match == nil || match[1] != i.Version {
		return ""
	}
	return i.Version
}

func (s monaiLabelOpenAPISpec) findInfoRoute() *monaiLabelInfoRoute {
	for path := range s.Paths {
		prefix, found := strings.CutSuffix(path, "/activelearning/{strategy}")
		if !found {
			continue
		}
		_, hasInfer := s.Paths[prefix+"/infer/{model}"]
		_, hasLabels := s.Paths[prefix+"/datastore/label"]
		infoPath := prefix + "/info/"
		getInfo := s.Paths[infoPath].Get
		if hasInfer && hasLabels && getInfo != nil {
			return &monaiLabelInfoRoute{path: infoPath, authRequired: len(getInfo.Security) > 0}
		}
	}
	return nil
}

func (r monaiLabelInfoRoute) reachableByInfoFingerprinter() bool {
	return !r.authRequired && r.path == (&MONAILabelInfoFingerprinter{}).ProbeEndpoint()
}

func buildMONAILabelCPE(version string) string {
	if version == "" {
		return MONAILabelWildcardCPE
	}
	return fmt.Sprintf("%s%s:*:*:*:*:*:*:*", MONAILabelCPEPrefix, version)
}
