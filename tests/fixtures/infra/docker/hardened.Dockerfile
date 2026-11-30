# syntax=docker/dockerfile:1
FROM node:22.11.0-bookworm-slim@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef AS builder
WORKDIR /src
COPY package.json package-lock.json ./
RUN --mount=type=secret,id=npm_token npm ci
COPY src ./src
RUN npm run build

FROM gcr.io/distroless/nodejs22-debian12@sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210
ENV NODE_ENV=production \
    DB_PASSWORD_FILE=/run/secrets/db_password
COPY --from=builder /src/dist /app
EXPOSE 8080
USER 10001:10001
HEALTHCHECK --interval=30s --timeout=3s CMD ["/nodejs/bin/node", "/app/health.js"]
CMD ["/app/server.js"]
