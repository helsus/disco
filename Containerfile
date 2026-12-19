# syntax=docker.io/docker/dockerfile:1.29@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

ARG AL2023_DIGEST=sha256:fac8d9a44a3e7aa9bdff0457e32af541b2b317fe9673bf6cca3f0fc61f4670db
ARG AL2023=public.ecr.aws/amazonlinux/amazonlinux:2023@${AL2023_DIGEST}
ARG RUST_IMAGE=docker.io/library/rust:1.100.1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578

FROM ${RUST_IMAGE} AS rust

FROM ${AL2023} AS toolchain
# renovate: datasource=crate depName=cargo-auditable
ARG CARGO_AUDITABLE_VERSION=0.7.8
# renovate: datasource=crate depName=cargo-about
ARG CARGO_ABOUT_VERSION=0.9.3

RUN dnf -y --setopt=install_weak_deps=False --nodocs install gcc cmake golang perl \
    && dnf clean all
COPY --link --from=rust /usr/local/rustup /usr/local/rustup
COPY --link --from=rust /usr/local/cargo /usr/local/cargo
ENV PATH=/usr/local/cargo/bin:/usr/local/bin:/usr/sbin:/usr/bin RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo CARGO_TERM_COLOR=never
RUN rustup toolchain link image "$(rustc --print sysroot)" \
    && cargo install --locked --root /usr/local cargo-auditable --version "=${CARGO_AUDITABLE_VERSION}" \
    && cargo install --locked --root /usr/local cargo-about --version "=${CARGO_ABOUT_VERSION}" --features cli \
    && rm -rf /usr/local/cargo/registry /usr/local/cargo/git

ENV RUSTUP_TOOLCHAIN=image

FROM toolchain AS fetch
COPY --link . /src

RUN cd /src && cargo fetch --locked

FROM fetch AS build
ARG SOURCE_DATE_EPOCH=0

RUN --network=none cd /src \
    && target=$(rustc --print host-tuple) \
    && cargo auditable build --frozen --offline --release --target "$target" --config \
        "target.$target.rustflags=['--remap-path-prefix=$CARGO_HOME=/cargo', '--remap-path-prefix=$PWD=/src']" \
    && install -D -m 0555 "target/$target/release/disco" /out/disco \
    && install -D -m 0644 -t /out/licenses LICENSE-MIT LICENSE-APACHE \
    && cargo about generate --frozen -c build/about.toml -o /out/licenses/THIRD-PARTY-NOTICES \
        build/about.hbs \
    && install -m 0644 "$CARGO_HOME"/registry/src/*/aws-lc-fips-sys-*/LICENSE \
        /out/licenses/LICENSE-AWS-LC

FROM ${AL2023} AS rootfs
ARG SOURCE_DATE_EPOCH=0

RUN mkdir -p /rootfs/etc/rpm /rootfs/var/lib/rpmmanifest \
    && echo '%_install_langs C.utf8' > /rootfs/etc/rpm/macros.image-language-conf \
    && dnf -y --installroot=/rootfs --releasever="$(rpm -q --qf '%{VERSION}' system-release)" \
        --setopt=install_weak_deps=False --nodocs install \
        glibc glibc-minimal-langpack libgcc system-release \
    && rpm --root=/rootfs -e --nodeps --noscripts bash ncurses-libs ncurses-base \
    && dnf -y --installroot=/rootfs clean all \
    && rpm --root=/rootfs -qa --qf "%{NAME}\t%{VERSION}-%{RELEASE}\t${SOURCE_DATE_EPOCH}\t%{BUILDTIME}\t%{VENDOR}\t%{EPOCH}\t%{SIZE}\t%{ARCH}\t%{EPOCHNUM}\t%{SOURCERPM}\n" \
        | grep -v '^gpg-pubkey' | LC_ALL=C sort > /rootfs/var/lib/rpmmanifest/container-manifest-2 \
    && grep -q "^glibc[[:space:]]" /rootfs/var/lib/rpmmanifest/container-manifest-2 \
    && rm -rf /rootfs/var/lib/rpm /rootfs/usr/lib/sysimage/rpm /rootfs/var/cache/dnf /rootfs/var/cache/ldconfig/* /rootfs/var/log/* /rootfs/var/lib/dnf /rootfs/dev/null \
    && test -s /rootfs/etc/ld.so.cache \
    && rm -rf /rootfs/usr/bin/* /rootfs/usr/sbin/* /rootfs/usr/libexec/* /rootfs/etc/yum.repos.d \
        /rootfs/etc/update-motd.d /rootfs/usr/lib/motd.d /rootfs/usr/lib/.build-id \
    && rm -rf /rootfs/usr/lib/locale /rootfs/usr/share/locale /rootfs/usr/share/i18n \
        /rootfs/usr/lib64/gconv /rootfs/usr/lib64/audit /rootfs/usr/lib/systemd /rootfs/usr/lib/debug \
        /rootfs/usr/lib64/libmvec.so* /rootfs/usr/lib64/libc_malloc_debug.so* \
        /rootfs/usr/lib64/libthread_db.so* /rootfs/usr/lib64/libSegFault.so \
        /rootfs/usr/lib64/libmemusage.so /rootfs/usr/lib64/libpcprofile.so \
        /rootfs/usr/lib64/libBrokenLocale.so* /rootfs/etc/services /rootfs/etc/X11 /rootfs/etc/pm \
        /rootfs/etc/cloud /rootfs/etc/profile.d /rootfs/etc/dnf \
    && rm -rf /rootfs/etc/bashrc /rootfs/etc/csh.cshrc /rootfs/etc/csh.login /rootfs/etc/profile \
        /rootfs/etc/inputrc /rootfs/etc/shells /rootfs/etc/environment /rootfs/etc/shadow \
        /rootfs/etc/gshadow /rootfs/etc/subuid /rootfs/etc/subgid /rootfs/etc/aliases \
        /rootfs/etc/exports /rootfs/etc/printcap /rootfs/etc/filesystems /rootfs/etc/ethertypes \
        /rootfs/etc/motd /rootfs/run/motd /rootfs/usr/lib/motd /rootfs/etc/issue /rootfs/etc/issue.net \
        /rootfs/usr/lib/issue /rootfs/usr/lib/issue.net /rootfs/etc/pki /rootfs/etc/rpm \
        /rootfs/usr/lib/rpm /rootfs/usr/lib/tmpfiles.d \
    && echo 'nonroot:x:65532:65532:nonroot:/nonexistent:/sbin/nologin' >> /rootfs/etc/passwd \
    && echo 'nonroot:x:65532:' >> /rootfs/etc/group \
    && ls /rootfs/usr/lib*/ld-linux-*.so.* >/dev/null \
    && test -e /rootfs/usr/lib64/libc.so.6 && test -e /rootfs/usr/lib64/libm.so.6 \
    && test -e /rootfs/usr/lib64/libgcc_s.so.1

FROM scratch AS runtime
ARG AL2023
ARG AL2023_DIGEST
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="disco" \
      org.opencontainers.image.description="Mail client autoconfiguration server" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0" \
      org.opencontainers.image.base.name="${AL2023%@*}" \
      org.opencontainers.image.base.digest="${AL2023_DIGEST}"
COPY --link --from=rootfs /rootfs/ /
COPY --link --from=build --chown=0:0 --chmod=0555 /out/disco /disco
COPY --link --from=build --chown=0:0 /out/licenses/ /usr/share/licenses/disco/
USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 CMD ["/disco", "health"]
ENTRYPOINT ["/disco"]
CMD ["serve"]
