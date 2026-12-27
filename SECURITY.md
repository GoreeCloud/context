# Security

Context is in early development. Use it with made-up files only.

## Report a security problem

Please report it privately to GoreeCloud Support, not in a public issue. Until Support itself runs, use its [private form on GitHub](https://github.com/GoreeCloud/support/security/advisories/new). It needs a GitHub account.

Name the product, GoreeCloud Context, and its version. The version of an installed Context is the SHA-256 of its program:

```bash
sha256sum "$(command -v gc-context)"
```

Leave out passwords, keys, the text of your files and names of people.

This is for faults in Context itself. Trouble with somebody else's own server goes to the person who runs it.

## What protects your files

The [foundation](docs/FOUNDATION.md) explains the protections and their limits, and the [lab guide](docs/LAB.md) how to use them.
