# Examples

Two minimal `package-lock.json` files that differ by exactly one version of one
package. They exist so the scanner's behaviour can be checked by hand and from
CI without a real project.

| Directory | `@tanstack/react-router` | Expected |
|-----------|--------------------------|----------|
| [`clean/`](clean/package-lock.json) | `1.169.9` — first patched release | exit 0, no findings |
| [`compromised/`](compromised/package-lock.json) | `1.169.5` — malicious, [GHSA-g7cv-rxg3-hmpx](https://github.com/advisories/GHSA-g7cv-rxg3-hmpx) | exit 2, one critical finding |

```bash
lockfile-lint examples/clean          # exit 0
lockfile-lint examples/compromised    # exit 2
```

The integrity hashes are placeholders; these lockfiles are scan fixtures, not
anything to install from.
