# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through [GitHub security advisories](https://github.com/SilverCory/caddygee/security/advisories/new). Don't open a public issue or pull request.

Include the affected version or commit, the component, and steps or a test that reproduce the problem. You'll get a response on the advisory. The fix is developed privately and released before the advisory is published, with credit to you unless you'd rather not have it.

## Supported versions

Only the latest release gets security fixes.

## Standards

[docs/security-standards.md](docs/security-standards.md) lists the rules changes must follow, and how the security tests work.

## How findings are handled

Unfixed findings aren't described in this repository. Each one goes through these steps:

1. It's filed as a draft security advisory, with a test that reproduces it.
2. The fix is developed privately.
3. The fix PR adds the test to the tree, publishes the finding in [security-review/findings/](security-review/findings/), and adds any new rule to [docs/security-standards.md](docs/security-standards.md).

The published findings are the fixed ones. A CI check fails if any file names a finding that isn't published.
