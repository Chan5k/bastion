# Bastion API — runs the Fastify server with tsx (no build step needed).
FROM node:22-slim
WORKDIR /app
COPY package.json package-lock.json* tsconfig.base.json ./
# Copy workspace manifests first for better layer caching.
COPY packages ./packages
COPY apps/api ./apps/api
RUN npm ci --omit=dev --no-audit --no-fund
ENV NODE_ENV=production
EXPOSE 4000
CMD ["npm", "run", "start", "-w", "@bastion/api"]
