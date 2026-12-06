# P.2a.5 version-matrix fixture: OpenSSL 1.1.1 (libssl.so.1.1).
#
# Base: Debian 11 (bullseye) ships OpenSSL 1.1.1n / 1.1.1w via `openssl` +
# `libssl1.1` packages. This pins the *oldest* LTS libssl the resolver is
# expected to handle — pre-`_ex` semantics are verified on 1.0.2 only
# (out of scope); 1.1.1 exports both the plain and `_ex` variants.
#
# The container payload:
#   * `python3` + `python3-pip` (python is dynamically linked against
#     libssl.so.1.1, confirmed via `ldd /usr/bin/python3`).
#   * `curl` (also links libssl.so.1.1 on bullseye).
#   * `sleep infinity` entrypoint — keeps the container's pid alive for
#     `docker inspect`-based pid lookup from the integration test host.
#
# Verification inside the container:
#   $ ldconfig -p | grep libssl
#     libssl.so.1.1 (libc6,x86-64) => /usr/lib/x86_64-linux-gnu/libssl.so.1.1
#   $ python3 -c 'import ssl; print(ssl.OPENSSL_VERSION)'
#     OpenSSL 1.1.1n  15 Mar 2022
#
# Memory `feedback_no_distro_specific_branches`: the distro choice here is
# purely the vehicle for a pinned libssl version. No runtime code in the
# resolver or uprobe stack branches on distro.

FROM debian:11-slim

# Don't prompt on any apt install, don't cache indexes beyond the layer.
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      python3 \
      python3-pip \
      libssl1.1 \
 && rm -rf /var/lib/apt/lists/*

# Sanity-check: abort the build if libssl.so.1.1 isn't discoverable by
# the dynamic linker cache. This catches a regression where the base
# image rotates and libssl1.1 gets replaced by libssl3 under a compat
# alias — we want the build to fail loudly if the pin drifts.
RUN ldconfig -p | grep -q 'libssl.so.1.1' \
 || (echo 'ERR: libssl.so.1.1 not in ldconfig cache' >&2 && exit 1)

# Pid 1 stays alive until the integration test kills the container.
CMD ["sleep", "infinity"]
