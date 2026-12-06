# P.2a.5 version-matrix fixture: OpenSSL 3.0 (libssl.so.3 shipped by
# Debian 12 "bookworm" / Ubuntu 22.04 / Ubuntu 24.04 LTS lines).
#
# Debian 12 ships OpenSSL 3.0.x as the default system libssl. This is the
# *most common* libssl version in production today — enterprise Linux
# stacks that moved off 1.1.1 landed here.
#
# The container payload:
#   * `python3` + `python3-pip` — dynamically linked against libssl.so.3.
#   * `curl` — same.
#   * `sleep infinity` entrypoint.
#
# Verification inside the container:
#   $ ldconfig -p | grep libssl
#     libssl.so.3 (libc6,x86-64) => /usr/lib/x86_64-linux-gnu/libssl.so.3
#   $ python3 -c 'import ssl; print(ssl.OPENSSL_VERSION)'
#     OpenSSL 3.0.x ...
#
# The resolver should report `flavor = OpenSsl` and populate all four
# offsets (including `_ex` variants, which OpenSSL 3 exports
# unconditionally).

FROM debian:12-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      python3 \
      python3-pip \
 && rm -rf /var/lib/apt/lists/*

# Sanity-check: libssl.so.3 must be discoverable.
RUN ldconfig -p | grep -q 'libssl.so.3' \
 || (echo 'ERR: libssl.so.3 not in ldconfig cache' >&2 && exit 1)

CMD ["sleep", "infinity"]
