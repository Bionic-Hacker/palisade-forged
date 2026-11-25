# syntax=docker/dockerfile:1.7
# Palisade Forged web: build the SPA, serve it from an unprivileged nginx (UID 101, port 8080).
# In AWS the static build is served from private S3 via CloudFront OAC instead (Phase 5);
# this image exists for local development and parity testing.

ARG NODE_IMAGE=node:22-alpine@sha256:0a7108bf6c7bf5de370ffb1a3ed6be93d405b43ff159f681a8d18c0e2bc2e402
# Mainline nginx: the stable tag still ships 1.30.6, which has published critical CVEs fixed in
# 1.30.7 that its package repository does not yet carry.
ARG NGINX_IMAGE=nginxinc/nginx-unprivileged:alpine@sha256:b5047b9b76845eac124358373c6852377c52e4b05834a47647e955dd91cb8f1e

# checkov:skip=CKV_DOCKER_7: the base image is a build argument whose default above is pinned
FROM ${NODE_IMAGE} AS build
WORKDIR /build
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY . .
RUN npm run build

FROM ${NGINX_IMAGE} AS runtime
# OS security fixes published since the pinned base image was built (the scan gate blocks on a
# fixable high or critical package vulnerability, ADR-0020). The base image runs as UID 101.
USER root
RUN apk upgrade --no-cache
COPY --chown=root:root nginx.conf /etc/nginx/conf.d/default.conf
COPY --chown=root:root security-headers.conf /etc/nginx/snippets/security-headers.conf
COPY --chown=root:root --from=build /build/dist /usr/share/nginx/html
USER 101
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --retries=3 CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/"]
