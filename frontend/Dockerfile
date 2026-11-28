# syntax=docker/dockerfile:1.7
# Palisade Forged web: build the SPA, serve it from an unprivileged nginx (UID 101, port 8080).
# In AWS the static build is served from private S3 via CloudFront OAC instead (Phase 5);
# this image exists for local development and parity testing.

ARG NODE_IMAGE=node:22-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a
ARG NGINX_IMAGE=nginxinc/nginx-unprivileged:mainline-alpine@sha256:f5116ed4606f3eb015dd4a8e28cb9b351476dc0ad4bc6e9f93b19cec130cdf03

# checkov:skip=CKV_DOCKER_7: the base image is a build argument whose default above is pinned
FROM ${NODE_IMAGE} AS build
WORKDIR /build
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY . .
RUN npm run build

FROM ${NGINX_IMAGE} AS runtime
# OS security fixes published since the pinned base image was built (the scan gate blocks on a
# fixable high or critical package vulnerability, ADR-0008). The base image runs as UID 101.
USER root
# nginx and its modules come from nginx.org's Alpine repository (its signing key is already in
# the image), installed pinned to one version, so apk upgrade alone never moves them. They are
# re-added by name from nginx.org's mainline line: security fixes land there first, and nginx
# recommends mainline for production. (The stable image is still the base: same layout, user
# and configuration.)
RUN apk upgrade --no-cache \
 && apk add --no-cache \
      -X "https://nginx.org/packages/mainline/alpine/v$(cut -d. -f1,2 /etc/alpine-release)/main" \
      $(apk info | grep '^nginx') \
 && nginx -v \
 && (apk policy nginx || apk query --fields version nginx || true)
COPY --chown=root:root nginx.conf /etc/nginx/conf.d/default.conf
COPY --chown=root:root security-headers.conf /etc/nginx/snippets/security-headers.conf
COPY --chown=root:root --from=build /build/dist /usr/share/nginx/html
USER 101
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --retries=3 CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/"]
