# syntax=docker/dockerfile:1
#
# Builds the React + TypeScript + Vite dashboard (frontend/) into a static bundle and
# serves it with nginx, reverse-proxying /backend-api and /ws to the `backend` service
# (see frontend/nginx.conf) - the production equivalent of frontend/vite.config.ts's
# dev-server proxy.
#
# Build context is `frontend/` (see docker-compose.yml's `frontend.build.context`);
# this Dockerfile lives in `docker/` alongside other deployment assets, not inside
# frontend/ itself, but every COPY below is still resolved against that `frontend/`
# context.

# ---- Builder stage ----
FROM node:24-alpine AS builder

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY . .
RUN npm run build

# ---- Runtime stage ----
FROM nginx:1.27-alpine

COPY --from=builder /app/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf

EXPOSE 80
