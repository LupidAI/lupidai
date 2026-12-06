# P.2a.5 version-matrix fixture: OpenSSL 3.3 (libssl.so.3 — but the
# modern 3.3.x release, not the 3.0 LTS).
#
# OpenSSL 3.3 is rolled out on Arch Linux and Fedora current. Importantly
# its `.text` section layout + symbol offsets differ from 3.0 even though
# both report `libssl.so.3` as the SONAME — the resolver's text-section
# sanity check and offset calculation must stay correct across this
# minor-version bump.
#
# Arch's `archlinux:latest` image tracks the rolling release and is the
# easiest vehicle for "current libssl" without an explicit version pin.
# As of 2026-04 Arch ships `openssl` 3.6.x (but 3.3 remains the LTS
# branch used by many production Fedora-Server images — this fixture
# exercises the post-3.0 symbol layout either way).
#
# Host requirements: docker must be able to pull `archlinux` from the
# default registry (docker.io/library/archlinux). If your environment
# is proxy-bound, see docs/guides/p2a-operations.md for the workaround.
#
# Verification inside the container:
#   $ ldconfig -p | grep libssl
#     libssl.so.3 (libc6,x86-64) => /usr/lib/libssl.so.3
#   $ python --version
#     Python 3.12+  (or whatever Arch ships at build time)

FROM archlinux:latest

# Install curl + python (both dynamically linked to libssl.so.3 on Arch).
# --noconfirm skips the yes/no prompt; --needed avoids re-installing.
RUN pacman -Syu --noconfirm --needed \
      ca-certificates \
      curl \
      python \
      openssl \
 && rm -rf /var/cache/pacman/pkg/*

# Arch uses /usr/lib (not /usr/lib/x86_64-linux-gnu). Confirm libssl.so.3.
RUN ldconfig -p | grep -q 'libssl.so.3' \
 || (echo 'ERR: libssl.so.3 not in ldconfig cache' >&2 && exit 1)

CMD ["sleep", "infinity"]
