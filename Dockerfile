FROM node:22-alpine AS base

WORKDIR /app

RUN apk add --no-cache openssl libc6-compat

RUN corepack enable && corepack prepare pnpm@10.26.1 --activate

FROM base AS builder

COPY package.json pnpm-lock.yaml* ./

RUN pnpm install

COPY . .

RUN pnpm exec prisma generate

RUN pnpm build

FROM base AS prod-deps

COPY package.json pnpm-lock.yaml* ./

RUN pnpm install --prod

COPY prisma ./prisma

RUN pnpm exec prisma generate

FROM node:22-alpine AS runner

WORKDIR /app

ENV NODE_ENV=production

RUN apk add --no-cache openssl libc6-compat && \
    adduser -D -u 1001 appuser

COPY --from=prod-deps --chown=appuser:appuser /app/node_modules ./node_modules
COPY --from=builder --chown=appuser:appuser /app/dist ./dist
COPY --from=builder --chown=appuser:appuser /app/prisma ./prisma
COPY --from=builder --chown=appuser:appuser /app/package.json ./package.json
COPY --chown=appuser:appuser docker-entrypoint.sh ./docker-entrypoint.sh
RUN chmod +x ./docker-entrypoint.sh

USER appuser

EXPOSE 3010

ENTRYPOINT ["./docker-entrypoint.sh"]
CMD ["node", "dist/server.js"]
