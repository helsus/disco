# Sign Apple profiles

iOS and macOS show a signed configuration profile as verified, and an unsigned one as
unverified. This page shows how to sign the profiles disco serves, with a key file or a
hardware key.

disco signs one profile per provider, without the email address, and serves that copy to
everyone; iOS asks for the address on install. A second account of the same provider replaces
the first. Unsigned profiles stay prefilled for the address. To prefill signed profiles too,
see [Sign per address](#sign-per-address).

## Before you begin

You need a publicly trusted certificate for the disco host, such as
`autoconfig.example.com`, with one of these keys:

- ECDSA P-256 or P-384
- RSA 2048, 3072 or 4096

Prefer a key used only for signing.

## Set up signing

1. Put the certificate chain and key where disco can read them, owned by uid 65532 with mode
   0400 or 0440. disco warns about looser modes on the key, PIN, auth and password files, and
   refuses to read a key as root.
1. Add a `[sign]` section to the config:

   ```toml
   [sign]
   cert = "/run/secrets/disco/fullchain.pem"  # leaf, then intermediates
   key = "/run/secrets/disco/privkey.pem"
   ```

1. Check the config, then verify a served profile:

   ```sh
   disco check
   curl -d emailaddress=alice@example.com https://autoconfig.example.com/profile.mobileconfig |
     openssl cms -verify -inform DER -purpose any -out /dev/null
   ```

## Renew the certificate

disco checks the pair every 60 s and loads a renewed one. A renewed pair that is expired or
not yet valid never replaces the serving one.

Mount the directory that holds the files, not the files themselves: a file mount pins the old
inode.

With certbot, `live/` holds root-only symlinks, so copy the files in from a deploy hook:

```sh
#!/bin/sh
set -e
[ "$RENEWED_LINEAGE" = /etc/letsencrypt/live/autoconfig.example.com ] || exit 0
d=/srv/disco/sign
install -o 65532 -g 65532 -m 0400 "$RENEWED_LINEAGE/fullchain.pem" "$d/.fullchain.pem.new"
install -o 65532 -g 65532 -m 0400 "$RENEWED_LINEAGE/privkey.pem" "$d/.privkey.pem.new"
mv -f "$d/.fullchain.pem.new" "$d/fullchain.pem"
mv -f "$d/.privkey.pem.new" "$d/privkey.pem"
```

> [!NOTE]
> With rootless Podman, uid 65532 maps to a subuid. Chown the files to your subuid start plus
> 65531, or use `UserNS=keep-id:uid=65532,gid=65532` as
> [deploy/disco.container](../deploy/disco.container) does.

## Encrypt the key

disco reads PKCS#8 encrypted keys (PBES2 with PBKDF2-HMAC-SHA-2 and AES-CBC).

1. Encrypt the key:

   ```sh
   openssl pkcs8 -topk8 -v2 aes-256-cbc -in privkey.pem -out privkey.enc.pem
   ```

1. Write the passphrase, at least 14 bytes, to a file stored apart from the key.
   [deploy/disco.container](../deploy/disco.container) seals it to the host's TPM with
   `systemd-creds`.
1. Set `password_file` in `[sign]` to that file.

## Use a hardware key

With an HSM, a cloud KMS or a TPM, the key never enters disco's memory.

### PKCS#11

Set `key` to an [RFC 7512](https://www.rfc-editor.org/rfc/rfc7512) URI:

```toml
key = "pkcs11:token=disco;object=sign?module-path=/usr/lib/pkcs11/vendor.so&pin-source=/run/secrets/disco-pin"
```

The module must sign `CKM_ECDSA` or `CKM_RSA_PKCS` over SHA-256, and exactly one private key
must match the URI. `pin-value` is refused: use `pin-source`.

The image has only glibc and libgcc, so the module must need no other library. The Google
Cloud KMS and AWS CloudHSM modules fit; YubiHSM 2's needs OpenSSL. If the module talks TLS,
mount a CA bundle, as the image has none.

### TPM 2.0

Set `key` to a persistent handle. `device` defaults to `/dev/tpmrm0`.

```toml
key = "tpm:0x81000001?auth-source=/run/secrets/disco-tpm-auth"
```

The key must be an unrestricted signing key with `fixedtpm` and `userwithauth`. To create one
with `tpm2-tools` and request its certificate:

```sh
openssl rand -base64 24 | tr -d '\n' > tpm-auth
tpm2_createprimary -C o -c primary.ctx
tpm2_create -C primary.ctx -G ecc256:ecdsa-sha256 -p file:tpm-auth -u key.pub -r key.priv \
  -a 'fixedtpm|fixedparent|sensitivedataorigin|userwithauth|sign'
tpm2_load -C primary.ctx -u key.pub -r key.priv -c key.ctx
tpm2_evictcontrol -C o -c key.ctx 0x81000001
openssl req -new -provider tpm2 -provider default -key 'handle:0x81000001?pass' \
  -passin file:tpm-auth -subj /CN=autoconfig.example.com -out disco.csr
```

## Limit signatures

A cloud KMS may bill per signature. Past a limit, profile downloads get 503 with
`Retry-After`; profiles already signed still go out.

| Setting | Window | PKCS#11 default | TPM and file default |
| --- | --- | --- | --- |
| `max_per_hour` | Any 60 minutes | 600 | No limit |
| `max_per_day` | Any 24 hours | 2000 | No limit |

`0` means no limit. Counts are per process and start from zero on restart. Once
`max_per_day` is spent, profiles may get 503 for up to 25 hours. disco logs WARN at 90% and
at the limit.

Each start of `serve`, `check` or `show --format mobileconfig` makes one uncounted test
signature, and `show` signs its profile uncounted too.

## Sign per address

With `per_address = true` in `[sign]`, each download is signed for its address, so iOS asks
only for the password. Each new address spends a signature; disco keeps up to 1024 signed
profiles until the pair reloads, so a repeat download costs nothing.

The last tenth of each limit is a reserve for the shared profiles. Once a window is down to
it, downloads get the shared profile without the address instead of 503. Without limits, every
new address signs.

Anyone can post addresses, so keep the proxy's per-client limit on profile downloads
([deploy](deploy.md)).

## Troubleshooting

| Problem | What disco does |
| --- | --- |
| Wrong PIN or authValue | Turns signing off until a `[sign]` file changes, to spare the device's lockout counter. |
| Certificate does not match the key, at startup | `check` exits 2. `serve` exits 2 for a file key; for a device key, it turns signing off until a `[sign]` file changes. |
| Certificate does not match the key, at renewal | Keeps the old pair and logs an error. |
| Certificate expired or not yet valid, at startup | `check` exits 2, and so does `show` for a device key. `serve` sends unsigned profiles. |
| PIN, auth or module file missing at startup | `serve` exits 2. |
| No key, or several, of the certificate's type match the URI | `check` exits 2. `serve` retries as for a device error. |
| Device error or timeout, or a missing TPM device | Profiles get 503. disco retries after a minute, backing off to once an hour. |
| No answer within 30 s at startup | Turns signing off until the device answers. |

While signing is off, profiles not yet signed get 503. A device that never answers needs a
restart.
