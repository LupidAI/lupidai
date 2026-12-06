# P.2a.5 version-matrix fixture: BoringSSL (bundled inside Node.js).
#
# Node statically links BoringSSL into `node` itself for its built-in
# `crypto`/`tls` modules — it does NOT dynamically load a `libssl.so`,
# and `ldd node` reports no libssl reference. That matters for the
# resolver: a bare Node process cannot be resolved because the
# SSL_* symbols live in the `node` binary's own symbol table under
# BoringSSL-prefixed names, not in a separately-mmapped `libssl.so.*`.
#
# This fixture is the **negative** leg of the version matrix — it
# documents that the current resolver (library-centric) does not cover
# statically-bundled BoringSSL inside Node. The universal-interception
# chain picks up the dynamic-libssl case today; statically-bundled
# libssl (Node/BoringSSL, Go/crypto-tls, static Rust/rustls) is explicit
# future work (P.2a.5 notes document this; P.2b / P.2d track static).
#
# To keep the integration test useful we install `python3-pip` on top
# of node:22-alpine (Alpine's busybox + python3 gives us an actual
# dynamic libssl in parallel — a Python process in this container DOES
# link to Alpine's libssl.so, so the resolver can attach to the Python
# pid even though Node itself is opaque).
#
# Verification inside the container:
#   $ ldconfig -p | grep libssl    (Alpine: no ldconfig, use ldd)
#   $ ldd /usr/bin/python3 | grep libssl
#     libssl.so.3 => /lib/libssl.so.3
#   $ ldd /usr/local/bin/node | grep libssl
#     (no match — BoringSSL is statically linked)
#   $ node -e 'console.log(process.versions.openssl)'
#     "3.0.13+quic"   (BoringSSL reports an OpenSSL-compatible version)

FROM node:22-alpine

# Alpine doesn't ship ldconfig by default; installing
# `ca-certificates` + `python3` pulls in Alpine's libssl.so.3 (OpenSSL)
# as a dynamic dep.
RUN apk add --no-cache \
      ca-certificates \
      curl \
      python3 \
      openssl

# Sanity-check: Alpine's libssl.so.3 must be present. We don't have
# ldconfig on Alpine, so we check the file path directly.
RUN test -e /lib/libssl.so.3 \
 || test -e /usr/lib/libssl.so.3 \
 || (echo 'ERR: Alpine libssl.so.3 not found' >&2 && exit 1)

# Sanity-check: `node` binary must exist + NOT link against libssl
# dynamically. We check `ldd` returns no libssl line.
RUN ! (ldd /usr/local/bin/node 2>/dev/null | grep -q 'libssl') \
 || (echo 'ERR: node unexpectedly links libssl dynamically' >&2 && exit 1)

CMD ["sleep", "infinity"]
