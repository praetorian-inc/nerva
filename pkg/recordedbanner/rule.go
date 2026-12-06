// Package recordedbanner evaluates data-only product fingerprints against saved bytes.
package recordedbanner

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"io"
	"regexp"
	"strings"
)

const (
	maxRuleBytes   = 16 << 10
	maxBannerBytes = 1 << 20
)

var productSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// Rule is a validated version 1 fingerprint. Use Parse to construct it.
type Rule struct {
	product  string
	literals []string
}

// Result identifies the product when every literal matched.
type Result struct {
	Matched bool   `json:"matched"`
	Product string `json:"product,omitempty"`
}

// Parse reads one strict JSON rule of at most 16 KiB.
func Parse(src io.Reader) (*Rule, error) {
	raw, err := readBounded(src, maxRuleBytes, "rule")
	if err != nil {
		return nil, err
	}
	var doc struct {
		Version  int      `json:"schema_version"`
		Product  string   `json:"product"`
		Contains []string `json:"contains"`
	}
	if err := json.Unmarshal(raw, &doc, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("invalid recorded-banner rule: %w", err)
	}
	if doc.Version != 1 {
		return nil, fmt.Errorf("schema_version must be 1")
	}
	if !productSlug.MatchString(doc.Product) {
		return nil, fmt.Errorf("product must match %s", productSlug)
	}
	if len(doc.Contains) < 1 || len(doc.Contains) > 16 {
		return nil, fmt.Errorf("contains must specify 1 to 16 literals")
	}
	seen := make(map[string]bool, len(doc.Contains))
	for i, literal := range doc.Contains {
		if strings.TrimSpace(literal) == "" || len(literal) > 256 {
			return nil, fmt.Errorf("contains[%d] must be nonblank and at most 256 bytes", i)
		}
		if seen[literal] {
			return nil, fmt.Errorf("contains[%d] repeats an earlier literal", i)
		}
		seen[literal] = true
	}
	return &Rule{product: doc.Product, literals: doc.Contains}, nil
}

// Match checks a recorded banner of at most 1 MiB. The input may contain arbitrary bytes.
func (r *Rule) Match(src io.Reader) (Result, error) {
	if r == nil || len(r.literals) == 0 {
		return Result{}, fmt.Errorf("uninitialized recorded-banner rule")
	}
	banner, err := readBounded(src, maxBannerBytes, "banner")
	if err != nil {
		return Result{}, err
	}
	for _, literal := range r.literals {
		if !bytes.Contains(banner, []byte(literal)) {
			return Result{}, nil
		}
	}
	return Result{Matched: true, Product: r.product}, nil
}

func readBounded(src io.Reader, limit int64, name string) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(src, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", name, limit)
	}
	return raw, nil
}
