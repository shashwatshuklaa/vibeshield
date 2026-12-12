# syntax=docker/dockerfile:1

FROM node:22-alpine AS builder
WORKDIR /app

RUN corepack enable && corepack prepare pnpm@12.23.0 --activate

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml tsconfig.base.json ./
COPY packages/types/package.json packages/types/package.json
COPY packages/env/package.json packages/env/package.json
COPY packages/database/package.json packages/database/package.json
COPY packages/queue/package.json packages/queue/package.json
COPY workers/security-worker/package.json workers/security-worker/package.json

RUN pnpm install --frozen-lockfile

COPY packages/config packages/config
COPY packages/types packages/types
COPY packages/env packages/env
COPY packages/database packages/database
COPY packages/queue packages/queue
COPY workers/security-worker workers/security-worker

RUN pnpm --filter @vibeshield/security-worker... run build

FROM node:22-alpine AS runtime
WORKDIR /app

ENV NODE_ENV=production

RUN apk add --no-cache docker-cli \
  && corepack enable && corepack prepare pnpm@12.23.0 --activate

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY packages/types/package.json packages/types/package.json
COPY packages/env/package.json packages/env/package.json
COPY packages/database/package.json packages/database/package.json
COPY packages/queue/package.json packages/queue/package.json
COPY workers/security-worker/package.json workers/security-worker/package.json

RUN pnpm install --frozen-lockfile --prod

COPY --from=builder /app/packages/types/dist packages/types/dist
COPY --from=builder /app/packages/env/dist packages/env/dist
COPY --from=builder /app/packages/database/dist packages/database/dist
COPY --from=builder /app/packages/queue/dist packages/queue/dist
COPY --from=builder /app/workers/security-worker/dist workers/security-worker/dist
COPY scripts/scanners/diagnose-scanners.mjs scripts/scanners/diagnose-scanners.mjs

RUN mkdir -p /app/.scanner-cache /tmp/vibeshield-worker && chown -R node:node /app /tmp/vibeshield-worker
USER node

HEALTHCHECK --interval=60s --timeout=15s --start-period=20s --retries=3 \
  CMD node scripts/scanners/diagnose-scanners.mjs || exit 1

CMD ["node", "workers/security-worker/dist/worker.js"]
