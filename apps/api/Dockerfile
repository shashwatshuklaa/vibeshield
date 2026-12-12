# syntax=docker/dockerfile:1

FROM node:22-slim AS builder
WORKDIR /app

RUN corepack enable && corepack prepare pnpm@12.23.0 --activate

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml tsconfig.base.json ./
COPY packages/types/package.json packages/types/package.json
COPY packages/env/package.json packages/env/package.json
COPY packages/database/package.json packages/database/package.json
COPY packages/queue/package.json packages/queue/package.json
COPY apps/api/package.json apps/api/package.json

RUN pnpm install --frozen-lockfile

COPY packages/config packages/config
COPY packages/types packages/types
COPY packages/env packages/env
COPY packages/database packages/database
COPY packages/queue packages/queue
COPY apps/api apps/api

RUN pnpm --filter @vibeshield/api... run build

FROM node:22-slim AS runtime
WORKDIR /app

ENV NODE_ENV=production

RUN corepack enable && corepack prepare pnpm@12.23.0 --activate

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY packages/types/package.json packages/types/package.json
COPY packages/env/package.json packages/env/package.json
COPY packages/database/package.json packages/database/package.json
COPY packages/queue/package.json packages/queue/package.json
COPY apps/api/package.json apps/api/package.json

RUN pnpm install --frozen-lockfile --prod

COPY --from=builder /app/packages/types/dist packages/types/dist
COPY --from=builder /app/packages/env/dist packages/env/dist
COPY --from=builder /app/packages/database/dist packages/database/dist
COPY --from=builder /app/packages/queue/dist packages/queue/dist
COPY --from=builder /app/apps/api/dist apps/api/dist

RUN chown -R node:node /app
USER node

EXPOSE 4000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 4000) + (process.env.API_PREFIX || '/api/v1') + '/health/ready').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "apps/api/dist/server.js"]
