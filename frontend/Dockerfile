# Build the dashboard, then serve it with nginx, which also reverse-proxies
# /api (REST and the alert WebSocket) to the backend so the browser only ever
# talks to one origin.
FROM node:20-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
# Empty = same-origin API through the proxy below. Set it to split-host.
ARG VITE_API_URL=
ENV VITE_API_URL=$VITE_API_URL
RUN npm run build

FROM nginxinc/nginx-unprivileged:1.27-alpine
# Rendered by the image's entrypoint with envsubst into conf.d/default.conf.
ENV BACKEND_URL=http://backend:8000
COPY nginx/default.conf.template /etc/nginx/templates/default.conf.template
# Opt-in realip config for running behind another proxy (TRUSTED_PROXIES).
COPY nginx/15-trusted-proxies.sh /docker-entrypoint.d/15-trusted-proxies.sh
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
    CMD wget -q -O /dev/null http://127.0.0.1:8080/ || exit 1
