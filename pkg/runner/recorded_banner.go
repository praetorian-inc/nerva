package runner

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/praetorian-inc/nerva/pkg/recordedbanner"
	"github.com/spf13/cobra"
)

func newRecordedBannerCommand() *cobra.Command {
	var rulePath, bannerPath string
	cmd := &cobra.Command{
		Use:   "recorded-banner",
		Short: "Match a local recorded banner against a JSON fingerprint",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ruleFile, err := os.Open(rulePath) // #nosec G304 -- --rule selects the local file the operator asked to read.
			if err != nil {
				return fmt.Errorf("open rule: %w", err)
			}
			defer ruleFile.Close()
			rule, err := recordedbanner.Parse(ruleFile)
			if err != nil {
				return err
			}
			src := cmd.InOrStdin()
			if bannerPath != "-" {
				bannerFile, err := os.Open(bannerPath) // #nosec G304 -- --banner selects the local capture the operator asked to read.
				if err != nil {
					return fmt.Errorf("open banner: %w", err)
				}
				defer bannerFile.Close()
				src = bannerFile
			}
			result, err := rule.Match(src)
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
		},
	}
	cmd.Flags().StringVar(&rulePath, "rule", "", "file containing a version 1 recorded-banner JSON rule")
	cmd.Flags().StringVar(&bannerPath, "banner", "", "file containing captured bytes, or - for stdin")
	_ = cmd.MarkFlagRequired("rule")
	_ = cmd.MarkFlagRequired("banner")
	return cmd
}
