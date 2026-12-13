# API keys

`caddygee-cli consumers` manages the Firestore documents [`verify_api_key`](policies.md#verify_api_key) reads, from a consumers file kept next to each proxy bundle. Each key goes into its own Secret Manager secret, which only the readers listed in the file can read. Keys never appear in git, in logs or in Terraform state.

## The file

`<dir>/<api>/<file>`, beside `<dir>/<api>/apiproxy`. `--file` names it, `consumers.yaml` by default. caddygee knows nothing about environments: a `sync` applies one file name to one project, so keep one file per environment, such as `consumers-preview.yaml` and `consumers-prod.yaml`, and have your pipeline pass the right one.

```yaml
product:
  quota: 200/minute        # optional; sets the product's quota flow variables
consumers:
  app-bff:
    readers:
      - serviceAccount:bff@my-project.iam.gserviceaccount.com
  orders-partner:
    readers: [user:partner@example.com]
    rotation: 2            # raise to replace the key
    enabled: false         # revokes the key, keeps the secret
```

| Field | Required | Default | Notes |
|---|---|---|---|
| `product.quota` | No | none | `<limit>/<minute\|hour\|day>`. Read by a `Quota` policy through the `verifyapikey.*` flow variables |
| `consumers.<name>` | — | — | Lowercase letters, digits and hyphens. One app, and one key, per API |
| `readers` | Yes | — | IAM members granted `roles/secretmanager.secretAccessor` on the key's secret. The list replaces the secret's accessors |
| `rotation` | No | `1` | Raising it mints a new key and revokes the old one at once |
| `enabled` | No | `true` | `false` revokes the key. Setting it back to `true` restores the same key |

An empty file is valid: the product is created with no consumers. The product's `base_paths` come from the bundle's proxy endpoints, so a key only works on its own proxy. A proxy endpoint with no base path or `/` fails `validate` and `sync`: the gateway doesn't route a proxy at `/`, and a product for it would cover nothing.

## What `sync` writes

| Thing | ID | Contents |
|---|---|---|
| Product | `api_products/<api>` | Base paths and quota |
| App | `apps/<api>_<consumer>` | Status, product, the key's hash, rotation, secret name |
| Key | `api_keys/<sha256 of key>` | App ID, enabled |
| Secret | `apikey_<api>_<consumer>` | The key, one version per rotation |

Every document carries `managed_by: caddygee-cli consumers`. `sync` never changes or removes a document without it, with one exception: an existing `api_products/<api>` is taken over, because products hold no secrets. An unmanaged app with the same ID fails that consumer, and the rest carry on.

Products and apps also record the project that owns them: `--owner-project`, the project that deploys the proxies, which defaults to `--project`. caddygee only accepts a key on routes deployed by its owner. `sync` fails a product or app that belongs to another project instead of changing it.

Secrets `sync` creates carry the labels `managed-by: caddygee-cli` and `caddygee-owner: <owner project>`. `sync` fails a consumer whose `apikey_<api>_<consumer>` secret exists without them or with another owner, rather than adding a key to it and granting its readers access to the versions already there. A secret created before the owner label existed is accepted without it when the owner project's app document already uses it.

Managed consumers and products that no file lists are reported, and removed only with `--prune`: the app, its key and its secret are deleted. `--prune` only removes the owner project's documents. It refuses to run when no consumers file was found, so a mistyped `--file` or `--dir` can't delete every key. To remove a project's last consumers, keep a consumers file that lists none.

The gateway caches keys, apps, developers and products for 5 minutes, so a revoked or rotated key keeps working for up to 5 minutes. Apps `sync` creates have no developer document, so deactivating a developer doesn't affect them.

## Running it

```sh
caddygee-cli consumers validate --dir proxies --file consumers-preview.yaml

caddygee-cli consumers sync --dir proxies --file consumers-preview.yaml \
  --project my-preview-project --secret-location us-east4 --prune --dry-run
```

`sync` uses Application Default Credentials. It reports each change, carries on after a failure, and exits non-zero if any failed. `--dry-run` still reads Firestore and Secret Manager.

A consumer reads its key with:

```sh
gcloud secrets versions access latest --project my-preview-project --secret apikey_orders-api_app-bff
```

## Permissions

| On | Role | Why |
|---|---|---|
| The project | `roles/datastore.user` | Reads and writes the documents |
| The project | `roles/secretmanager.admin`, with the condition below | Creates `apikey_*` secrets, adds versions and sets readers, without access to the project's other secrets |

The condition is `resource.name.startsWith("projects/<project number>/secrets/apikey_")`. It must use the project number, not the project ID.
