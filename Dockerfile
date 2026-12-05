# celomem server. Build: docker build -t celomem .
# Run:   docker run -d --env-file celomem.env -p 3000:3000 celomem
# Put it behind an HTTPS reverse proxy (Caddy, nginx, Traefik) that sets
# X-Forwarded-For; share links need HTTPS for the browser's crypto APIs.

FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
ENV NEXT_TELEMETRY_DISABLED=1
RUN npm run build

FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 PORT=3000 HOSTNAME=0.0.0.0
COPY --from=build --chown=node:node /app/.next/standalone ./
COPY --from=build --chown=node:node /app/.next/static ./.next/static
USER node
EXPOSE 3000
CMD ["node", "server.js"]
