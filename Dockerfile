FROM node:22-alpine AS builder
WORKDIR /app
COPY package.json package-lock.json ./
COPY apps/hub/package.json apps/hub/package.json
COPY packages/contracts/package.json packages/contracts/package.json
COPY packages/cli/package.json packages/cli/package.json
RUN npm ci
COPY . .
RUN npm run build -w @secure-hub/hub

FROM node:22-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
COPY --from=builder /app/package.json /app/package-lock.json ./
COPY --from=builder /app/tsconfig.base.json ./tsconfig.base.json
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/apps/hub ./apps/hub
COPY --from=builder /app/packages/contracts ./packages/contracts
COPY --from=builder /app/packages/cli ./packages/cli
RUN addgroup -S app && adduser -S app -G app && chown -R app:app /app
USER app
EXPOSE 3000
CMD ["sh", "-c", "node apps/hub/scripts/migrate.mjs && node apps/hub/scripts/seed.mjs && npm run start -w @secure-hub/hub"]
