# syntax=docker/dockerfile:1.7

# Pin Node 22 slim by digest (bookworm-slim 22.21.0).
FROM node:22.21.0-bookworm-slim@sha256:f9f7f95dcf1f007b007c4dcd44ea8f7773f931b71dc79d57c216e731c87a090b AS build
WORKDIR /app
RUN apt-get update \
  && apt-get upgrade -y \
  && apt-get install -y --no-install-recommends python3 make g++ \
  && rm -rf /var/lib/apt/lists/*
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.json tsconfig.build.json ./
COPY src ./src
RUN npm run build \
  && npm prune --omit=dev

FROM node:22.21.0-bookworm-slim@sha256:f9f7f95dcf1f007b007c4dcd44ea8f7773f931b71dc79d57c216e731c87a090b AS runtime
WORKDIR /app
ENV NODE_ENV=production
# Apply Debian security updates, then drop npm/npx/corepack (runtime needs node only).
RUN apt-get update \
  && apt-get upgrade -y \
  && apt-get purge -y --auto-remove \
  && rm -rf /var/lib/apt/lists/* \
  && groupadd --gid 10001 connector \
  && useradd --uid 10001 --gid 10001 --home-dir /app --shell /usr/sbin/nologin connector \
  && mkdir -p /data \
  && rm -rf /usr/local/lib/node_modules/npm \
       /usr/local/lib/node_modules/corepack \
       /usr/local/bin/npm \
       /usr/local/bin/npx \
       /usr/local/bin/corepack \
  && chown -R connector:connector /app /data
COPY --from=build --chown=connector:connector /app/package.json /app/package-lock.json ./
COPY --from=build --chown=connector:connector /app/node_modules ./node_modules
COPY --from=build --chown=connector:connector /app/dist ./dist
USER 10001:10001
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:8080/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "dist/server.js"]
