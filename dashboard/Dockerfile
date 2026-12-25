# Build the dashboard
FROM node:24-alpine AS builder

WORKDIR /app

COPY package*.json ./
RUN npm ci

COPY . .

# Where the browser finds the API. /api is passed on by nginx (see nginx.conf.template).
ARG VITE_API_URL=/api
ENV VITE_API_URL=$VITE_API_URL
RUN npm run build

# Serve it
FROM nginx:alpine

COPY nginx.conf.template /etc/nginx/templates/default.conf.template
COPY --from=builder /app/dist /usr/share/nginx/html

ENV MAX_UPLOAD_MB=500
# Only needed if VITE_API_URL points at another address
ENV DASHBOARD_CONNECT_SRC=

EXPOSE 80
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s CMD wget -q -O /dev/null http://127.0.0.1/healthz || exit 1
