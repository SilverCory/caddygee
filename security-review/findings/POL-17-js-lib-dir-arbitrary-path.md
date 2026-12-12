# POL-17: `js_callout lib_dir` loads JavaScript from any directory on the gateway, and library errors are ignored

| Field | Detail |
|---|---|
| Severity | Informational |
| Confidence | Likely (read in code, not run) |
| Component | js_callout |
| Location | `modules/apigeecompat/javascript_callout.go:76-98`, `105-132`, `269-273` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | tenant with deploy rights |
| CWE | CWE-73 External Control of File Name or Path |
| Status | Open |

## Summary
`lib_dir` is a filesystem path taken from the fragment. At Provision the gateway reads and runs every `*.js` file in it. A tenant can execute any `.js` file present in the container image or on mounted volumes in its own runtime, and Provision errors reveal whether a directory exists. Runtime errors in library files are discarded (`_ = err`), so a broken library silently leaves functions undefined.

## Details
There is no restriction to a tenant-owned directory, and the transpiler never emits `lib_dir` (it is also dropped inside `when`, POL-07), so it exists only for hand-written fragments. Reading arbitrary files more generally is covered by SRV-01; this is the module-level piece that would remain under a directive allowlist.

## Reproduction
Not run.

## Impact
Minimal today (no sensitive `.js` files are expected in the image); a path-confinement gap if one is ever added.

## Recommendation
Remove `lib_dir` from tenant-facing config, or resolve it under a fixed per-tenant root and reject `..` and absolute paths. Return library runtime errors from Provision by running libraries once there. Test: `lib_dir /etc` fails Provision.
