# disco

Mail client autoconfiguration server

## Checks

- `just check` is the gate, and CI runs the same recipes. Lints in `Cargo.toml` deny
  `unwrap`, `expect`, `panic!`, `unreachable!` and `unsafe`, and require a reason on every
  `#[expect]`.
- `just test-devices` runs the PKCS#11 and TPM tests in the dev container, which has
  SoftHSM2 and swtpm. Without them the tests skip, or fail under `CI=true`.
- `just image` builds the image; it runs no tests. Run it after changing the Containerfile,
  `build/` or dependencies.
- Golden files in `tests/golden/` are what clients parse; change them only on purpose.

## Rules

- Secrets come only from files, never env or argv, because the process list and container
  inspect expose both.
- Keys stay in `Zeroizing`, and no key, PIN or TPM auth value may reach a log or error
  message. The redaction is structural, not a guess at which value is secret: messages name
  the config field (`SignFile`, `UriError`, `[ui]` field names), never a path or value from
  `[sign]` or `[ui]`; reports print no source lines, only `file:line`; serde messages
  pass through `unquoted`; `KeySource::parse` refuses `pin-value` outright.
- Never log a full email address; the logs leave the host.
- All request input is hostile. Markup goes out through quick-xml or serde only, never
  `format!`, so escaping cannot be forgotten.
- File IO and signing go through `spawn_blocking`, and every wait has a timeout: a hung HSM or
  TPM must not stall the server.
- A new dependency must earn its place against "super small": default features off,
  `just deny` green. A few lines of std usually win.
- Workflows reference actions by exact tag, locked in `.github/workflows/actions.lock`
  (`just actions-lock`). Every step is a pinned action or a `just` recipe, so CI and local
  runs match.
- Every fixed bug gets a test that fails without the fix.
