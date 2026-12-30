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

import "net/http"

// BeyondtrustPRAFingerprinter detects BeyondTrust Privileged Remote Access (PRA,
// formerly Bomgar) portals. See classifyBeyondtrust for the detection rules.
//
// The appliance serves its version at /get_rdf, but it is not read for PRA, so the
// CPE is always cpe:2.3:a:beyondtrust:privileged_remote_access:*:*:*:*:*:*:*:*
type BeyondtrustPRAFingerprinter struct{}

func init() {
	Register(&BeyondtrustPRAFingerprinter{})
}

func (f *BeyondtrustPRAFingerprinter) Name() string {
	return "beyondtrust-pra"
}

func (f *BeyondtrustPRAFingerprinter) Match(resp *http.Response) bool {
	return isBeyondtrustCandidate(resp)
}

func (f *BeyondtrustPRAFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if !f.Match(resp) || classifyBeyondtrust(body) != beyondtrustPRA {
		return nil, nil
	}
	return &FingerprintResult{
		Technology: "beyondtrust-pra",
		CPEs:       []string{"cpe:2.3:a:beyondtrust:privileged_remote_access:*:*:*:*:*:*:*:*"},
		Metadata: map[string]any{
			"vendor":  "BeyondTrust",
			"product": string(beyondtrustPRA),
		},
	}, nil
}
