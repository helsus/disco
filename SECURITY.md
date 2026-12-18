# Security policy

## Report a vulnerability

Open a private advisory: **Security** tab, then **Report a vulnerability**. Don't open a public issue.

Include the disco version or image digest, the config without secrets, and steps to reproduce.

## Supported versions

The latest release and `main`. Fixes are not backported.

## Scope

In scope: the binary, the published image, and the proxy configs and Quadlet unit in `deploy/`.

Out of scope:

- Deployments that expose disco without a proxy or forward hosts the operator doesn't own. disco trusts `Host` and `X-Forwarded-Proto` by design.
- Missing rate limiting. That is the proxy's job.
- Dependency vulnerabilities that don't affect disco. Report them upstream.
