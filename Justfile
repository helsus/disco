# Task entry points. `just` lists them; CI runs the same recipes.

set shell := ["bash", "-euo", "pipefail", "-c"]
set script-interpreter := ["bash", "-euo", "pipefail"]

image := env("DISCO_IMAGE", "localhost/disco:dev")
dev_image := "localhost/disco-devcontainer"
engine := env("CONTAINER_ENGINE", if `command -v podman || true` != "" { "podman" } else { "docker" })
grype_image := "ghcr.io/anchore/grype:v0.124.0@sha256:4a04a5aa499cf7b31034a7a64adc098d642ab35b76535db878503dfacf8e9a77"
host_platform := if arch() == "aarch64" { "linux/arm64" } else { "linux/amd64" }

[private]
default:
    @just --list --unsorted

check: fmt-check lint test doc-check fuzz-check deny lint-actions actions-lock-check

dev:
    cargo run --locked -- --config "$(just dev-config)" serve

[script]
dev-config:
    cfg=target/dev/disco.toml
    mkdir -p target/dev
    { echo 'listen = "127.0.0.1:8080"'; cat examples/disco.toml; } > "$cfg"
    echo "$cfg"

fmt:
    cargo fmt --all

fmt-check:
    cargo fmt --all -- --check

lint:
    cargo clippy --locked --all-targets -- -D warnings

test *args:
    cargo nextest run --locked --no-tests=pass {{ args }}

doc-check:
    RUSTDOCFLAGS="${RUSTDOCFLAGS:+$RUSTDOCFLAGS }-D warnings" cargo doc --locked --no-deps --document-private-items

fuzz target *args:
    cd fuzz && cargo +nightly fuzz run {{ target }} -- -max_len=2048 {{ args }}

fuzz-check:
    cargo check --locked --manifest-path fuzz/Cargo.toml

deny:
    cargo deny --locked check --hide-inclusion-graph
    cargo deny --locked --manifest-path fuzz/Cargo.toml --config "{{ justfile_directory() }}/deny.toml" check --hide-inclusion-graph advisories

lint-actions:
    zizmor --offline --pedantic .github

actions-lock: gh-actions-lock
    gh actions-lock --no-interactive

[script]
actions-lock-check:
    if ! command -v gh >/dev/null && [ "${CI:-}" != true ]; then
        echo "actions-lock-check: skipped, gh is not installed (CI runs it)" >&2
        exit 0
    fi
    just gh-actions-lock
    gh actions-lock --verify-local

[private]
[script]
gh-actions-lock:
    want=v0.5.1
    have=$(gh extension list | awk -F '\t' '$2 == "github/gh-actions-lock" { print $3 }')
    if [ -z "$have" ]; then
        gh extension install github/gh-actions-lock --pin "$want"
    elif [ "$have" != "$want" ]; then
        echo "gh-actions-lock is $have, want $want: gh extension remove gh-actions-lock" >&2
        exit 1
    fi

release:
    {{ engine }} build -q -t {{ dev_image }} .devcontainer >/dev/null
    mkdir -p target/container
    {{ engine }} run --rm --security-opt label=disable -v "$PWD:/workspaces/disco" -w /workspaces/disco -v disco-cache:/cache \
        -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/target \
        -e OWNER={{ if engine == "docker" { '"$(id -u):$(id -g)"' } else { "" } }} {{ dev_image }} \
        sh -c 'cargo build --locked --release && install -m0755 /cache/target/release/disco target/container/disco && if [ -n "$OWNER" ]; then chown "$OWNER" target/container/disco; fi'

test-devices:
    {{ engine }} build -q -t {{ dev_image }} .devcontainer >/dev/null
    {{ engine }} run --rm --security-opt label=disable -v "$PWD:/workspaces/disco" -w /workspaces/disco -v disco-cache:/cache \
        -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/target -e CI=true {{ dev_image }} \
        cargo test --locked -- sign::pkcs11 sign::tpm

[script]
image platform=host_platform:
    export SOURCE_DATE_EPOCH="$(git log -1 --format=%ct 2>/dev/null || echo 0)"
    revision="$(git rev-parse --verify -q HEAD 2>/dev/null || echo unknown)"
    args=(--platform {{ platform }} -f Containerfile -t {{ image }}
        --build-arg SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" --build-arg REVISION="$revision")
    if [ "{{ engine }}" = podman ]; then
        podman build "${args[@]}" --format docker \
            --source-date-epoch "$SOURCE_DATE_EPOCH" --rewrite-timestamp .
    else
        docker buildx build "${args[@]}" --provenance=false \
            --output type=docker,rewrite-timestamp=true .
    fi

image-run: image
    {{ engine }} run --rm -it --read-only --cap-drop=all --security-opt=no-new-privileges \
        --memory=128m --memory-swap=128m --ulimit core=0 -p 127.0.0.1:8080:8080 \
        -v ./examples/disco.toml:/etc/disco/disco.toml:ro,z -e DISCO_CONFIG=/etc/disco/disco.toml \
        {{ image }}

[private]
[script]
ci-image-env:
    if [ "${GITHUB_REF_TYPE:-}" = tag ]; then
        want=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)
        if [ "${GITHUB_REF_NAME#v}" != "$want" ]; then
            echo "tag ${GITHUB_REF_NAME} does not match Cargo.toml version ${want}" >&2
            exit 1
        fi
    fi
    echo "image=ghcr.io/${GITHUB_REPOSITORY,,}"
    echo "epoch=$(git log -1 --format=%ct)"

[private]
ci-image-digest:
    mkdir -p digests && printf '%s\n' "${DIGEST:?}" > "digests/${ARCH:?}"

[private]
[script]
ci-image-index: imagetools-format
    mapfile -t tags <<<"$TAGS"
    mapfile -t notes <<<"${ANNOTATIONS:?}"
    amd64=$(<digests/amd64) arm64=$(<digests/arm64)
    if [ "${GITHUB_REF_TYPE:-}" = tag ]; then
        own=$IMAGE:${GITHUB_REF_NAME#v}
    else
        own=$IMAGE:sha-$(git rev-parse HEAD)
    fi
    [[ " ${tags[*]} " == *" $own "* ]] || { echo "$own is not in TAGS" >&2; exit 1; }
    docker buildx imagetools create "${tags[@]/#/--tag=}" "${notes[@]/#manifest:/--annotation=index:}" \
        "$IMAGE@$amd64" "$IMAGE@$arm64" >&2
    digest=$(docker buildx imagetools inspect --format '{{{{ .Manifest.Digest }}' "$own")
    just image-verify "${tags[@]}" >&2
    echo "digest=$digest"

# Compares the OCI layout in rebuild/ with the image pushed for ARCH.
[private]
[script]
ci-image-reproduce: imagetools-format
    pushed=${IMAGE:?}@$(<"digests/${ARCH:?}")
    want=$(docker buildx imagetools inspect --format \
        '{{{{ range .Manifest.Manifests }}{{{{ with .Platform }}{{{{ .OS }}/{{{{ .Architecture }}{{{{ end }} {{{{ .Digest }}{{{{ println }}{{{{ end }}' \
        "$pushed" | awk -v p="linux/$ARCH" '$1 == p { print $2 }')
    got=$(jq -r '.manifests[0].digest' rebuild/index.json)
    if [ "$got" = "$want" ]; then
        echo "linux/$ARCH reproduced: $got"
        exit 0
    fi
    echo "linux/$ARCH: rebuilt $got, pushed ${want:-nothing}" >&2
    parts='.config.digest, .layers[].digest, .annotations'
    diff <(docker buildx imagetools inspect --raw "$IMAGE@$want" | jq "$parts") \
        <(jq "$parts" "rebuild/blobs/sha256/${got#sha256:}") >&2 || true
    exit 1

# Writes each platform's SBOM from the index to sbom/ARCH.spdx.json and prints ARCH=digest.
[private]
[script]
ci-image-sbom: imagetools-format
    ref=${IMAGE:?}@${DIGEST:?}
    children=$(docker buildx imagetools inspect --format \
        '{{{{ range .Manifest.Manifests }}{{{{ with .Platform }}{{{{ .OS }}/{{{{ .Architecture }}{{{{ end }} {{{{ .Digest }}{{{{ println }}{{{{ end }}' \
        "$ref")
    mkdir -p sbom
    for p in linux/amd64 linux/arm64; do
        digest=$(awk -v p="$p" '$1 == p { print $2 }' <<<"$children")
        [ -n "$digest" ] || { echo "$ref has no $p" >&2; exit 1; }
        out=sbom/${p#*/}.spdx.json
        docker buildx imagetools inspect --format "{{{{ json (index .SBOM \"$p\").SPDX }}" "$ref" >"$out"
        grep -q '"spdxVersion"' "$out" || { echo "$ref: no SPDX SBOM for $p" >&2; exit 1; }
        echo "${p#*/}=$digest"
    done

[private]
[script]
ci-image-edge: imagetools-format
    head=$(git rev-parse HEAD)
    rev=$(docker buildx imagetools inspect --format \
        '{{{{ index (index .Image "linux/amd64").Config.Labels "org.opencontainers.image.revision" }}' \
        "$IMAGE:edge" 2>/dev/null) || rev=""
    if [ -n "$rev" ] && [ "$rev" != "$head" ] && git merge-base --is-ancestor "$head" "$rev" 2>/dev/null; then
        echo "edge is at $rev, newer than $head: not moved" >&2
        exit 0
    fi
    docker buildx imagetools create --tag "$IMAGE:edge" "$IMAGE@${DIGEST:?}"
    just image-verify "$IMAGE:edge"

[positional-arguments]
[script]
image-verify *tags: imagetools-format
    gh_repo=${GITHUB_REPOSITORY:-helsus/disco}
    repo=${IMAGE:-ghcr.io/$gh_repo}
    repo=${repo,,}
    tags=("$@")
    if [ ${#tags[@]} -eq 0 ]; then
        releases=$(gh release list --repo "$gh_repo" --exclude-drafts --limit 1000 \
            --json tagName --jq '.[].tagName')
        tags=(edge)
        for v in $releases; do
            [[ $v == v[0-9]* ]] || continue
            v=${v#v}
            tags+=("$v")
            # No X.Y for a pre-release.
            if [[ $v != *-* ]]; then tags+=("${v%.*}"); fi
        done
    fi
    failed=0
    for t in $(printf '%s\n' "${tags[@]}" | sort -u); do
        if [[ $t == */* ]]; then ref=$t; else ref=$repo:$t; fi
        if ! children=$(docker buildx imagetools inspect --format \
            '{{{{ range .Manifest.Manifests }}{{{{ .Digest }} {{{{ with .Platform }}{{{{ .OS }}/{{{{ .Architecture }}{{{{ end }}{{{{ println }}{{{{ end }}' \
            "$ref"); then
            echo "$ref: does not resolve" >&2; failed=1; continue
        fi
        platforms=$(awk '{ print $2 }' <<<"$children" | LC_ALL=C sort | tr '\n' ' ')
        if [ "$platforms" != "linux/amd64 linux/arm64 unknown/unknown unknown/unknown " ]; then
            echo "$ref: children are $platforms, want both platforms and an attestation each" >&2
            failed=1
        fi
        while read -r digest _; do
            [ -n "$digest" ] || continue
            docker buildx imagetools inspect --raw "${ref%:*}@$digest" >/dev/null 2>&1 ||
                { echo "$ref: child $digest is gone" >&2; failed=1; }
        done <<<"$children"
    done
    exit "$failed"

# Fails on high or critical vulnerabilities with a fix; default: edge and the latest release.
[positional-arguments]
[script]
image-scan *tags:
    gh_repo=${GITHUB_REPOSITORY:-helsus/disco}
    repo=${IMAGE:-ghcr.io/$gh_repo}
    repo=${repo,,}
    tags=("$@")
    if [ ${#tags[@]} -eq 0 ]; then
        tags=(edge)
        latest=$(gh release list --repo "$gh_repo" --exclude-drafts --exclude-pre-releases \
            --limit 1 --json tagName --jq '.[].tagName')
        if [ -n "$latest" ]; then tags+=("${latest#v}"); fi
    fi
    failed=0
    for t in "${tags[@]}"; do
        if [[ $t == */* ]]; then ref=$t; else ref=$repo:$t; fi
        for p in linux/amd64 linux/arm64; do
            echo "== $ref $p" >&2
            {{ engine }} run --rm -v disco-grype:/cache -e GRYPE_DB_CACHE_DIR=/cache \
                -e GRYPE_CHECK_FOR_APP_UPDATE=false {{ grype_image }} "registry:$ref" \
                --platform "$p" --only-fixed --fail-on high || failed=1
        done
    done
    exit "$failed"

[private]
[script]
imagetools-format:
    help=$(docker buildx imagetools inspect --help 2>&1) || true
    if ! grep -q -- '--format' <<<"$help"; then
        echo "docker buildx imagetools inspect has no --format (Podman's docker wrapper?): install Docker with buildx" >&2
        exit 1
    fi

[private]
ci-test-deps:
    sudo apt-get update -q
    sudo apt-get install -y -q --no-install-recommends softhsm2 swtpm
