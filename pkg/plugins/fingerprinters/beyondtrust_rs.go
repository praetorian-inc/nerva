// Copyright 2026 Praetorian Security, Inc.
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

/*
Package fingerprinters provides HTTP fingerprinting for BeyondTrust Remote Support.

# Detection Strategy

BeyondTrust Remote Support (RS, formerly Bomgar) serves a support portal at the root
page. classifyBeyondtrust holds the rules that tell it from Privileged Remote Access
(PRA) and from pages that only mention it.

# Version Extraction

One unauthenticated GET of /get_rdf, sent only after the root page matched, returns a
binary string table whose header holds the version. PRA serves the same file, so it
never decides which product this is. A fourth component is dropped because NVD lists
RS releases with three. Many appliances leave the version blank (8 of 8 live portals
checked in December 2026); the CPE then keeps its wildcard.

# What We Do NOT Detect

  - Portals whose "powered_by_text" element does not link to the vendor, unless they say
    "remote support" beside an appliance path. Without the path they are not reported;
    without the words, generic BeyondTrust or Bomgar markers make them PRA.
  - PRA portals that link to the vendor but never name PRA: they are reported as RS.

# CPE

	cpe:2.3:a:beyondtrust:remote_support:{version}:*:*:*:*:*:*:*
*/
package fingerprinters

import (
	"bytes"
	"io"
	"net/http"
	"regexp"
)

const (
	beyondtrustRDFPath = "/get_rdf?comp=sdcust&locale_code=en-us"

	// The version is in the header; the rest is a large string table.
	beyondtrustRDFMaxRead = 512
)

var beyondtrustRDFVersionPattern = regexp.MustCompile(`^(\d{1,3}(?:\.\d{1,3}){2})(?:\.\d{1,3})?$`)

// BeyondtrustRSFingerprinter detects BeyondTrust Remote Support portals.
type BeyondtrustRSFingerprinter struct{}

func init() { Register(&BeyondtrustRSFingerprinter{}) }

func (f *BeyondtrustRSFingerprinter) Name() string { return "beyondtrust-rs" }

func (f *BeyondtrustRSFingerprinter) Match(resp *http.Response) bool {
	return isBeyondtrustCandidate(resp)
}

func (f *BeyondtrustRSFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if !f.Match(resp) || classifyBeyondtrust(body) != beyondtrustRS {
		return nil, nil
	}
	return &FingerprintResult{
		Technology: "beyondtrust-rs",
		CPEs:       []string{buildBeyondtrustRSCPE("*")},
		Metadata: map[string]any{
			"vendor":  "BeyondTrust",
			"product": string(beyondtrustRS),
		},
	}, nil
}

func (f *BeyondtrustRSFingerprinter) Followup(client *http.Client, baseURL, host string, result *FingerprintResult) {
	req, err := http.NewRequest(http.MethodGet, baseURL+beyondtrustRDFPath, nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", probeUserAgent)
	req.Host = host
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return
	}

	// The read error is ignored because the parser rejects truncated data.
	data, _ := io.ReadAll(io.LimitReader(resp.Body, beyondtrustRDFMaxRead))
	if version := parseBeyondtrustRDFVersion(data); version != "" {
		result.Version = version
		result.CPEs = []string{buildBeyondtrustRSCPE(version)}
	}
}

// parseBeyondtrustRDFVersion reads the version from a /get_rdf header:
//
//	"0 Successful\n" locale "\n" digits "\n" "BRDF" + 3 bytes + 0x91 + length + 0x81 + version
//
// where length counts the 0x81 byte and the version. It works on bytes because Go
// regexps match runes and cannot match a raw 0x91.
func parseBeyondtrustRDFVersion(data []byte) string {
	before, after, found := bytes.Cut(data, []byte("BRDF"))
	if !found || !bytes.HasPrefix(before, []byte("0 Successful\n")) {
		return ""
	}
	if len(after) < 6 || after[3] != 0x91 || after[5] != 0x81 {
		return ""
	}
	end := 5 + int(after[4])
	if end < 6 || end > len(after) {
		return ""
	}
	m := beyondtrustRDFVersionPattern.FindSubmatch(after[6:end])
	if m == nil {
		return ""
	}
	return string(m[1])
}

func buildBeyondtrustRSCPE(version string) string {
	return "cpe:2.3:a:beyondtrust:remote_support:" + version + ":*:*:*:*:*:*:*"
}
