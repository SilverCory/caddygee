package main

import (
	"errors"
	"fmt"

	"cloud.google.com/go/firestore"
	"github.com/spf13/cobra"
	secretmanager "google.golang.org/api/secretmanager/v1"

	"caddygee/internal/apikeys"
)

func apikeysCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "apikeys",
		Short: "Manage API products, apps and keys from consumers.yaml files",
		Long: `Each proxy folder <dir>/<api> may hold a consumers.yaml naming the
consumers that get a key for that API, in which environments, and who can read
each key. See docs/api-keys.md.`,
	}
	cmd.AddCommand(apikeysValidateCmd(), apikeysSyncCmd())
	return cmd
}

func apikeysValidateCmd() *cobra.Command {
	var dir string
	cmd := &cobra.Command{
		Use:          "validate",
		Short:        "Check every consumers.yaml under --dir without touching any cloud resource",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			apis, err := apikeys.Load(dir)
			if err != nil {
				return err
			}
			for _, api := range apis {
				fmt.Fprintf(cmd.OutOrStdout(), "%s: %d consumer(s), base paths %v\n", api.Name, len(api.Consumers), api.BasePaths)
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&dir, "dir", "d", "", "Directory of proxy folders, each <api>/apiproxy (required)")
	_ = cmd.MarkFlagRequired("dir")
	return cmd
}

func apikeysSyncCmd() *cobra.Command {
	var (
		dir            string
		environment    string
		project        string
		database       string
		secretLocation string
		prune          bool
		dryRun         bool
	)
	cmd := &cobra.Command{
		Use:   "sync",
		Short: "Make one environment's API products, apps, keys and key secrets match consumers.yaml",
		Long: `For every consumer listed for --environment, creates its app and a key,
stores the key in the Secret Manager secret apikey_<api>_<consumer>, and grants
the consumer's readers roles/secretmanager.secretAccessor on it. Raising a
consumer's rotation mints a new key and revokes the old one. enabled: false
revokes the key but keeps the secret.

Documents this command didn't create are never changed or removed, except an
api_products document, which is taken over when a consumers.yaml names it.

Uses Application Default Credentials. They need roles/datastore.user on the
Firestore project, and on the secrets: create, IAM policy and version access.`,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if secretLocation == "" {
				return errors.New("--secret-location is required")
			}
			apis, err := apikeys.Load(dir)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			fs, err := firestore.NewClientWithDatabase(ctx, project, database)
			if err != nil {
				return fmt.Errorf("connecting to Firestore: %w", err)
			}
			defer fs.Close()
			sm, err := secretmanager.NewService(ctx)
			if err != nil {
				return fmt.Errorf("connecting to Secret Manager: %w", err)
			}
			return apikeys.Sync(ctx,
				apikeys.NewFirestoreStore(fs),
				apikeys.NewSecretManager(sm, project, secretLocation),
				apis,
				apikeys.Options{Environment: environment, Prune: prune, DryRun: dryRun},
				cmd.OutOrStdout())
		},
	}
	f := cmd.Flags()
	f.StringVarP(&dir, "dir", "d", "", "Directory of proxy folders, each <api>/apiproxy (required)")
	f.StringVar(&environment, "environment", "", "Environment name matched against each consumer's environments (required)")
	f.StringVar(&project, "project", "", "Project holding caddygee's Firestore database and the key secrets (required)")
	f.StringVar(&database, "database", "(default)", "Firestore database; must match caddygee's FIRESTORE_DATABASE_ID")
	f.StringVar(&secretLocation, "secret-location", "", "Region new key secrets are replicated to (required)")
	f.BoolVar(&prune, "prune", false, "Remove apps, keys, secrets and products this command created that no consumers.yaml asks for")
	f.BoolVar(&dryRun, "dry-run", false, "Print the changes without making them; still reads Firestore and Secret Manager")
	for _, name := range []string{"dir", "environment", "project"} {
		_ = cmd.MarkFlagRequired(name)
	}
	return cmd
}
