# CLI-06: `transpile` reads any file on the build host through `jsc://../` or a symlink and embeds it in the fragment

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | caddygee-cli transpile (JavaScript policy resources) |
| Location | `internal/transpiler/mapper.go:857-868`; related `internal/deployclient/run.go:29-41` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | Bundle author whose bundle is transpiled in someone else's CI |
| CWE | CWE-22 Improper Limitation of a Pathname to a Restricted Directory |
| Status | Open |

## Summary
`resolveResourceURL` joins the text after `jsc://` onto `resources/jsc` without checking the result stays inside the bundle, and `os.ReadFile` follows symlinks. A bundle can pull any file readable by the CI job (credentials files, `/proc/self/environ`, other repos' files) into the emitted fragment, which is printed to stdout by default, stored as a build artifact, posted to the gateway and kept in GCS.

## Details
```go
filename := strings.TrimPrefix(resourceURL, prefix)
path := filepath.Join(bundleDir, "resources", "jsc", filename)   // mapper.go:863
data, err := os.ReadFile(path)
```
`deploy --dir` likewise follows symlinked `*.caddyfile` entries (`DirEntry.IsDir()` is false for a symlink), so a symlink in the fragments directory sends an outside file to the gateway; that path is lower risk because fragments are normally generated.

## Reproduction
Bundle with `policies/JS-1.xml`:
```xml
<Javascript name="JS-1"><ResourceURL>jsc://../../../../ci-secret.env</ResourceURL></Javascript>
```
and a file `ci-secret.env` containing `TOP_SECRET=hunter2` beside the bundle folder `b` (four levels up from `b/apiproxy/resources/jsc`). `caddygee-cli transpile -i b --fragment` emits:
```text
js_callout JS-1 {
    source `TOP_SECRET=hunter2
`
```
The same output results from `jsc://link.js` where `resources/jsc/link.js` is a symlink to the file.

## Impact
Disclosure of build-host files into artifacts and gateway config visible to more people than the CI secrets. Getting the content back to the bundle author depends on the pipeline (stdout in CI logs, artifacts, deploy error messages), so Low. Bundle authors can already run JavaScript on the gateway by design, but not read the CI host.

## Recommendation
Reject resource names containing `/`, `\` or `..` (Apigee resource names are flat), resolve with `filepath.EvalSymlinks` and require the result to be under `<bundle>/resources/jsc`, or open via `os.Root` (Go 1.24+). Apply the same `os.Root`/`Lstat` check in `deployclient.ReadDir`. Regression test: `jsc://../x.js` and a symlink to an outside file both produce an error.
