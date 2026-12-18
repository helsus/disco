# disco

disco is a mail client autoconfiguration server. You list your mail servers in a TOML file;
mail apps set themselves up from the user's address.

| Client | Protocol | Path |
| --- | --- | --- |
| Thunderbird and others | Autoconfig 1.1 and 1.2 | `/mail/config-v1.1.xml`, `/.well-known/autoconfig/mail/config-v1.1.xml`, `/.well-known/client-autoconfig.xml` |
| Outlook | Autodiscover POX and v2 | `/autodiscover/autodiscover.xml`, `/autodiscover/autodiscover.json` |
| PACC clients | draft-ietf-mailmaint-pacc | `/.well-known/user-agent-configuration.json` |
| CalDAV, CardDAV | RFC 6764 | `/.well-known/caldav`, `/.well-known/carddav` |
| Apple Mail | Configuration profile, optionally [signed](docs/signing.md) | `POST /profile.mobileconfig` |
| People | Setup page with a QR code | `/` |

## Quick start

```sh
just dev
curl -H 'Host: autoconfig.example.com' localhost:8080/mail/config-v1.1.xml
```

## Deploy

1. Copy [examples/disco.toml](examples/disco.toml) and list your providers.
1. Check it and preview an answer:

   ```sh
   alias disco='podman run --rm -v ./disco.toml:/etc/disco/disco.toml:ro,z ghcr.io/helsus/disco:edge -c /etc/disco/disco.toml'
   disco check
   disco show alice@example.com
   ```

1. Run it behind a TLS proxy:

   ```sh
   podman run --rm --read-only --cap-drop=all --security-opt=no-new-privileges \
     --memory=128m --memory-swap=128m --ulimit core=0 \
     -p 127.0.0.1:8080:8080 -v ./disco.toml:/etc/disco/disco.toml:ro,z \
     -e DISCO_CONFIG=/etc/disco/disco.toml ghcr.io/helsus/disco:edge
   ```

1. Publish the DNS records that `disco dns example.com --target HOST` prints.

After the first release, pin a version or digest instead of `edge`. For proxy rules, systemd
and logging, see [docs/deploy.md](docs/deploy.md).

## Commands

| Command | Description |
| --- | --- |
| `disco [-c FILE] serve` | Runs the server (default). `DISCO_CONFIG` also names the file. |
| `disco check` | Validates the config and signing pair. Exits 2 if invalid, 1 if unreadable. |
| `disco show ADDRESS [--format F]` | Prints an answer: `autoconfig`, `autodiscover`, `mobileconfig` or `pacc`. |
| `disco dns DOMAIN --target HOST [--shared-host]` | Prints DNS records. |
| `disco health` | Probes the local server. |

## Configure

[examples/disco.toml](examples/disco.toml) documents every setting. Restart to apply changes;
only the signing pair reloads by itself.

- In autoconfig and Autodiscover, an address whose domain no provider lists gets the provider
  of the host it asked. A `*` provider catches every domain.
- `[sign]` signs Apple profiles: see [docs/signing.md](docs/signing.md).
- `[ui]` brands the setup page. To add a language, add `locales/<ll-RR>.po`.

## Limitations

- No per-user lookups (LDAP, SQL, aliases).
- No Exchange protocols. Autodiscover answers IMAP, POP3 and SMTP only.
- OAuth only in PACC.
- No unencrypted mail connections.
- Linux only.

## Develop

Use the dev container, or install the toolchain from `rust-toolchain.toml` plus `just`,
`cargo-nextest`, `cargo-deny` and `zizmor`. AWS-LC needs a C compiler, CMake, Go and
Perl. The signing tests need `openssl`, SoftHSM2 and `swtpm`.

```sh
just          # list recipes
just check    # everything CI checks
just image    # build localhost/disco:dev
```

## Security

Report vulnerabilities privately: see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
