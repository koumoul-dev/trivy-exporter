##########################
FROM node:24.22.3-alpine3.24 AS base

WORKDIR /webapp
ENV NODE_ENV=production

##########################
FROM base AS package-strip

RUN apk add --no-cache jq moreutils
ADD package.json package-lock.json ./
# remove version from manifest for better caching when building a release
RUN jq '.version="build"' package.json | sponge package.json
RUN jq '.version="build"' package-lock.json | sponge package-lock.json

##########################
FROM base AS installer

RUN apk add --no-cache python3 make g++ git jq moreutils
RUN npm i -g clean-modules@3.1.1
COPY --from=package-strip /webapp/package.json package.json
COPY --from=package-strip /webapp/package-lock.json package-lock.json
RUN npm ci --omit=dev --omit=optional --no-audit --no-fund && npx clean-modules --yes

######################################
FROM base AS main

# pick up alpine fixes released after the base image, and drop npm/corepack (unused at runtime, they carry their own CVEs)
RUN apk upgrade --no-cache && rm -rf /usr/local/lib/node_modules /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack

COPY --from=installer /webapp/node_modules node_modules
# Trivy is always pinned by image digest, never by tag nor by an unverified download
COPY --from=ghcr.io/aquasecurity/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb /usr/local/bin/trivy /usr/local/bin/trivy
ADD /src src
ADD /index.ts index.ts
ADD package.json README.md LICENSE BUILD.json* ./

VOLUME /var/run/docker.sock
VOLUME /webapp/data
VOLUME /webapp/rootfs
EXPOSE 9000

CMD ["node", "index.ts"]