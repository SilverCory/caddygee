package main

import (
	"errors"
	"fmt"

	"cloud.google.com/go/firestore"
	"github.com/spf13/cobra"
	secretmanager "google.golang.org/api/secretmanager/v1"

	"caddygee/internal/apikeys"
)

func consumersCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "consumers",
		Short: "Manage API products, apps and keys from a consumers file in each proxy folder",
		Long: `Each proxy folder <dir>/<api> may hold a consumers file (--file, default
consumers.yaml) naming the consumers that get a key for that API and who can
read each key. Keep one file per environment, e.g. consumers-prod.yaml, and
pass its name with --file. See docs/api-keys.md.`,
	}
	cmd.AddCommand(consumersValidateCmd(), consumersSyncCmd())
	return cmd
}

func consumersValidateCmd() *cobra.Command {
	var dir, file string
	cmd := &cobra.Command{
		Use:          "validate",
		Short:        "Check every consumers file named --file under --dir without touching any cloud resource",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			apis, err := apikeys.Load(dir, file)
			if err != nil {
				return err
			}
			for _, api := range apis {
				fmt.Fprintf(cmd.OutOrStdout(), "%s/%s: %d consumer(s), base paths %v\n", api.Name, file, len(api.Consumers), api.BasePaths)
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&dir, "dir", "d", "", "Directory of proxy folders, each <api>/apiproxy (required)")
	cmd.Flags().StringVarP(&file, "file", "f", apikeys.DefaultFileName, "Consumers file name read from each proxy folder")
	_ = cmd.MarkFlagRequired("dir")
	return cmd
}

func consumersSyncCmd() *cobra.Command {
	var (
		dir            string
		file           string
		project        string
		owner          string
		database       string
		secretLocation string
		prune          bool
		dryRun         bool
	)
	cmd := &cobra.Command{
		Use:   "sync",
		Short: "Make a project's API products, apps, keys and key secrets match the consumers files",
		Long: `For every consumer in <dir>/<api>/<--file>, creates its app and a key,
stores the key in the Secret Manager secret apikey_<api>_<consumer>, and grants
the consumer's readers roles/secretmanager.secretAccessor on it. Raising a
consumer's rotation mints a new key and revokes the old one. enabled: false
revokes the key but keeps the secret.

Documents this command didn't create are never changed or removed, except an
api_products document, which is taken over when a consumers file names it.

Products and apps belong to --owner-project, the project that deploys the
proxies: caddygee only accepts their keys on that project's routes. A product
or app owned by another project is never changed, and --prune only removes
the owner's.

Uses Application Default Credentials. They need roles/datastore.user on the
Firestore project, and on the secrets: create, IAM policy and version access.`,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if secretLocation == "" {
				return errors.New("--secret-location is required")
			}
			if owner == "" {
				owner = project
			}
			apis, err := apikeys.Load(dir, file)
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
				apikeys.Options{Prune: prune, DryRun: dryRun, Owner: owner},
				cmd.OutOrStdout())
		},
	}
	f := cmd.Flags()
	f.StringVarP(&dir, "dir", "d", "", "Directory of proxy folders, each <api>/apiproxy (required)")
	f.StringVarP(&file, "file", "f", apikeys.DefaultFileName, "Consumers file name read from each proxy folder, e.g. consumers-prod.yaml")
	f.StringVar(&project, "project", "", "Project holding caddygee's Firestore database and the key secrets (required)")
	f.StringVar(&owner, "owner-project", "", "Project that deploys these proxies and owns their products and apps (default: --project)")
	f.StringVar(&database, "database", "(default)", "Firestore database; must match caddygee's FIRESTORE_DATABASE_ID")
	f.StringVar(&secretLocation, "secret-location", "", "Region new key secrets are replicated to (required)")
	f.BoolVar(&prune, "prune", false, "Remove apps, keys, secrets and products this command created that no consumers file lists")
	f.BoolVar(&dryRun, "dry-run", false, "Print the changes without making them; still reads Firestore and Secret Manager")
	for _, name := range []string{"dir", "project"} {
		_ = cmd.MarkFlagRequired(name)
	}
	return cmd
}
