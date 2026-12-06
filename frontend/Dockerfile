# syntax=docker/dockerfile:1.7
# node:22-alpine, pinned by digest (2026-10-14). Re-pin by running:
#   docker pull node:22-alpine && docker inspect --format='{{index .RepoDigests 0}}' node:22-alpine
ARG NODE_IMAGE=node:22-alpine@sha256:0a7108bf6c7bf5de370ffb1a3ed6be93d405b43ff159f681a8d18c0e2bc2e402

# ─────────────────────────────────────────────────────────────────────────────
# Stage 1 — Install dependencies
# Cache mounts:
#   * /root/.npm   — npm download cache; survives across builds.
# Without these mounts every build re-downloads ~1k tarballs from registry.
# ─────────────────────────────────────────────────────────────────────────────
FROM $NODE_IMAGE AS deps
WORKDIR /app
COPY package.json package-lock.json ./
# `npm ci` from the committed lockfile. Historically this image dropped the
# lockfile and ran `npm install` fresh, because an older npm only recorded
# the installing machine's own platform-native optional binaries in
# package-lock.json (npm/cli#4828), so a lockfile generated on macOS omitted
# the linux-musl variants of `@next/swc`, `lightningcss`, `@tailwindcss/oxide`
# and `@parcel/watcher`, and `next build` died with "Cannot find native
# binding … linux-<arch>-musl.node" under `npm ci`. That bug is fixed upstream
# (npm 10+ / lockfileVersion 3 records every platform's optional-dependency
# resolution regardless of the host that generated the lockfile — verified
# for this lockfile across darwin/linux x64/arm64 + musl/gnu). `npm ci` is now
# reproducible and byte-for-byte matches the committed lockfile.
RUN --mount=type=cache,target=/root/.npm,sharing=locked \
    npm ci --prefer-offline --no-audit --no-fund

# ─────────────────────────────────────────────────────────────────────────────
# Stage 2 — Build the Next.js app
# output: 'standalone' in next.config.ts creates a self-contained .next/standalone
# directory with only the files needed to run the server.
#
# Cache mount /app/.next/cache holds Next.js's incremental build cache —
# webpack/SWC outputs from the previous build. On a warm cache, `npm run build`
# only rebuilds changed routes/modules instead of starting cold.
# ─────────────────────────────────────────────────────────────────────────────
FROM $NODE_IMAGE AS builder
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
ENV NEXT_TELEMETRY_DISABLED=1
# AGENTUM_API_INTERNAL_URL is used in next.config.ts for rewrite destinations.
# Next.js bakes rewrites() into routes-manifest.json at build time, so this
# must be set here (not just at runtime) for the correct backend hostname to
# be embedded. Override with --build-arg AGENTUM_API_INTERNAL_URL=... for
# non-docker-compose deployments.
# Default = the docker-compose `agentum` service. Next.js compiles rewrites() at
# build time, so a Kubernetes (or other) deployment must pass this build arg
# explicitly, e.g. http://<release>-agentum.<namespace>.svc.cluster.local:7071.
ARG AGENTUM_API_INTERNAL_URL=http://agentum:7071
ENV AGENTUM_API_INTERNAL_URL=$AGENTUM_API_INTERNAL_URL
# M3 — browser-visible public URL of the central Rust API (default port 7071).
# Rendered as `--gateway` in the device / engine install commands the dashboard
# shows. NEXT_PUBLIC_* is inlined into the client bundle at build time, so it
# must be passed as a build arg (--build-arg / compose `build.args`). Empty →
# the UI renders an obvious `https://<your-agentum-api-host>:7071` placeholder.
ARG NEXT_PUBLIC_AGENTUM_PUBLIC_API_URL=
ENV NEXT_PUBLIC_AGENTUM_PUBLIC_API_URL=$NEXT_PUBLIC_AGENTUM_PUBLIC_API_URL
RUN --mount=type=cache,target=/app/.next/cache,sharing=locked \
    --mount=type=cache,target=/root/.npm,sharing=locked \
    npm run build

# ─────────────────────────────────────────────────────────────────────────────
# Stage 3 — Minimal runtime image
# ─────────────────────────────────────────────────────────────────────────────
FROM $NODE_IMAGE AS runner
WORKDIR /app

ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1
ENV PORT=3000
ENV HOSTNAME=0.0.0.0

RUN addgroup --system --gid 1001 nodejs \
 && adduser  --system --uid 1001 nextjs \
 # Strip npm/npx/corepack out of the runtime image. The standalone server
 # only needs the `node` binary; npm/npx/corepack are build-time tooling and
 # a meaningful attack-surface / CVE source to carry into production.
 && rm -rf /usr/local/lib/node_modules/npm \
           /usr/local/lib/node_modules/corepack \
 && rm -f  /usr/local/bin/npm \
           /usr/local/bin/npx \
           /usr/local/bin/corepack

# Copy the standalone server + static assets
COPY --from=builder /app/public                        ./public
COPY --from=builder --chown=nextjs:nodejs /app/.next/standalone ./
COPY --from=builder --chown=nextjs:nodejs /app/.next/static     ./.next/static

USER nextjs
EXPOSE 3000

CMD ["node", "server.js"]
