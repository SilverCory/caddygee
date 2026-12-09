package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/oauth2"
	"google.golang.org/api/idtoken"
	"google.golang.org/api/impersonate"

	"caddygee/internal/deployclient"
)

func deployCmd() *cobra.Command {
	var (
		deployURL   string
		audience    string
		dir         string
		changedOnly bool
		prune       bool
		impersonSA  string
		tokenFile   string
		insecure    bool
		dryRun      bool
	)
	cmd := &cobra.Command{
		Use:   "deploy",
		Short: "Deploy a directory of fragments to a caddygee /deploy endpoint",
		Long: `Deploys each <name>.caddyfile in --dir with <name> as the service name,
reporting each fragment and carrying on after a failure. Exits non-zero if
any fragment failed.

The ID token comes from, in order of precedence:
  --token-file                    a token you minted yourself (not refreshed)
  --impersonate-service-account   impersonation, with the email claim /deploy needs
  Application Default Credentials a service account key or the metadata server

Cloud Build's metadata server can't mint a token with the email claim, so in
Cloud Build impersonate the build's own service account. It needs
roles/iam.serviceAccountTokenCreator on itself.`,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if tokenFile == "" && audience == "" {
				return errors.New("--audience is required unless --token-file is set")
			}
			local, err := deployclient.ReadDir(dir)
			if err != nil {
				return fmt.Errorf("reading fragments: %w", err)
			}
			ctx := cmd.Context()
			ts, err := tokenSource(ctx, audience, impersonSA, tokenFile, cmd.InOrStdin())
			if err != nil {
				return err
			}
			client, err := deployclient.New(deployURL, ts, insecure)
			if err != nil {
				return err
			}
			return deployclient.Run(ctx, client, local, deployclient.Options{
				ChangedOnly: changedOnly,
				Prune:       prune,
				DryRun:      dryRun,
			}, cmd.OutOrStdout())
		},
	}
	f := cmd.Flags()
	f.StringVar(&deployURL, "url", "", "Full URL of the /deploy endpoint, e.g. https://gateway.example.com/deploy (required)")
	f.StringVar(&audience, "audience", "", "ID token audience; must equal the server's CADDYGEE_AUDIENCE")
	f.StringVarP(&dir, "dir", "d", "", "Directory of <name>.caddyfile fragments (required)")
	f.BoolVar(&changedOnly, "changed-only", false, "Skip fragments identical to the stored copy")
	f.BoolVar(&prune, "prune", false, "Remove stored fragments for the caller's project that aren't in --dir")
	f.StringVar(&impersonSA, "impersonate-service-account", "", "Mint the token by impersonating this service account")
	f.StringVar(&tokenFile, "token-file", "", "Read the ID token from this file (- for stdin) instead of minting one")
	f.BoolVar(&insecure, "insecure", false, "Allow an http:// URL (local testing only; the token is sent in the clear)")
	f.BoolVar(&dryRun, "dry-run", false, "Print what would be deployed and removed without changing anything")
	_ = cmd.MarkFlagRequired("url")
	_ = cmd.MarkFlagRequired("dir")
	return cmd
}

func tokenSource(ctx context.Context, audience, impersonateSA, tokenFile string, stdin io.Reader) (oauth2.TokenSource, error) {
	switch {
	case tokenFile != "":
		var (
			b   []byte
			err error
		)
		if tokenFile == "-" {
			b, err = io.ReadAll(stdin)
		} else {
			b, err = os.ReadFile(tokenFile)
		}
		if err != nil {
			return nil, fmt.Errorf("reading token: %w", err)
		}
		tok := strings.TrimSpace(string(b))
		if tok == "" {
			return nil, errors.New("token file is empty")
		}
		return oauth2.StaticTokenSource(&oauth2.Token{AccessToken: tok}), nil
	case impersonateSA != "":
		ts, err := impersonate.IDTokenSource(ctx, impersonate.IDTokenConfig{
			Audience:        audience,
			TargetPrincipal: impersonateSA,
			IncludeEmail:    true,
		})
		if err != nil {
			return nil, fmt.Errorf("impersonating %s: %w", impersonateSA, err)
		}
		return ts, nil
	default:
		ts, err := idtoken.NewTokenSource(ctx, audience)
		if err != nil {
			return nil, fmt.Errorf("getting ID token from Application Default Credentials (user credentials and Cloud Build need --impersonate-service-account): %w", err)
		}
		return ts, nil
	}
}
