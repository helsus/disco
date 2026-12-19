# Deploy disco

This page covers running the disco container in production: its settings, the TLS proxy in
front of it, logging, and the published images. For a first run, see the
[README](../README.md#deploy).

## Run the container

The image runs as uid 65532, so the config and any key files must be readable by that user.
Relative paths in the config resolve against the config's directory; paths in a key URI must
be absolute. Without a config, disco answers every request with 404.

For systemd, use the Quadlet unit [deploy/disco.container](../deploy/disco.container). Podman
ignores the image's `HEALTHCHECK`, so the unit passes it as `--health-cmd '["/disco", "health"]'`.

### Settings

| Setting | Default | Notes |
| --- | --- | --- |
| `listen` | `0.0.0.0:8080` | IPv4 only. Set `[::]:8080` for IPv4 and IPv6. Publish the port only on loopback or a private network. |
| `threads` | `1` | Runtime worker threads. One thread uses under 15 MB of RAM. |
| `log` | `text` | Log format on stdout: `text` or `json`. |

Past 512 open connections, disco refuses new ones but keeps a few for loopback, so
`disco health` still passes under a flood. The reserve needs `listen` on loopback, `0.0.0.0`
or `[::]`. A proxy that connects over loopback shares it.

## Put a TLS proxy in front

disco serves plain HTTP. Put a TLS proxy in front of it: start from the
[nginx](../deploy/nginx.conf) or [Traefik](../deploy/traefik.yml) example.

> [!IMPORTANT]
> disco trusts `Host` and `X-Forwarded-Proto`. Forward only your own hosts.

| The proxy must | Because |
| --- | --- |
| Pass `Host`, and overwrite `X-Forwarded-Proto` rather than append to it | disco builds its URLs and picks the provider from them. |
| Route the `autoconfig.`, `autodiscover.` and `ua-auto-config.` hosts to disco | Clients look these up for every mail domain. |
| On the mail domain itself, route only `/.well-known/autoconfig/`, `/.well-known/client-autoconfig.xml`, `/.well-known/caldav`, `/.well-known/carddav` and `/autodiscover/` (any case) | The rest of the site is yours. |
| Rate-limit per client, not per load balancer | Behind a balancer, use the forwarded client address. |
| Close idle upstream connections within 10 s | disco closes them then. |
| Offer TLS 1.3 | PACC requires it. |

## Logs

disco logs to stdout. A failure that stops it goes to stderr as plain text. `RUST_LOG` sets
the level, `info` by default; alert on WARN, which `error` and `off` hide.

disco never logs a full email address, but client requests carry one in the query, path or
body, so a proxy access log would. The nginx example keeps discovery requests out of its logs.
Do the same in any other proxy.

## Images

Images are published to `ghcr.io/helsus/disco` for linux/amd64 and linux/arm64. Each is
`scratch` with glibc, libgcc and one binary, about 10 MB, with no shell, running as
`nonroot` (65532). Every push is rebuilt on a fresh runner and must match byte for byte. The
index carries signed provenance; each platform image carries a signed SPDX SBOM:

```sh
gh attestation verify oci://ghcr.io/helsus/disco@sha256:INDEX_DIGEST --owner helsus
gh attestation verify oci://ghcr.io/helsus/disco@sha256:PLATFORM_DIGEST --owner helsus \
  --predicate-type https://spdx.dev/Document/v2.3
```

| Tag | Points to |
| --- | --- |
| `X.Y.Z`, `X.Y` | A release. |
| `edge` | The latest `main`. |
| `sha-<commit>` | One commit of `main`. |

### Registry upkeep

- Make the GHCR package public after the first publish.
- Never delete untagged versions: they are the platform images and attestations behind every
  tag. To prune, use a tool that keeps the children of tagged indexes, such as
  `dataaxiom/ghcr-cleanup-action`.
- `just image-verify` checks that every tag still resolves; `registry.yml` runs it daily.
- `just image-scan` fails on a fixable high or critical CVE in `edge` or the latest release;
  `registry.yml` runs it daily. Rebuild, or release, to pick up the fix.
