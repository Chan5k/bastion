FROM node:22-slim
WORKDIR /app
ENV NEXT_TELEMETRY_DISABLED=1

COPY package.json package-lock.json tsconfig.base.json ./
COPY packages ./packages
COPY apps/docs ./apps/docs
COPY apps/dashboard/package.json apps/dashboard/next.config.mjs apps/dashboard/postcss.config.mjs apps/dashboard/tailwind.config.ts apps/dashboard/tsconfig.json ./apps/dashboard/
RUN npm ci --no-audit --no-fund
COPY apps/dashboard/src ./apps/dashboard/src
COPY apps/dashboard/public ./apps/dashboard/public

ARG NEXT_PUBLIC_API_URL=http://api:4000
ENV NEXT_PUBLIC_API_URL=$NEXT_PUBLIC_API_URL
RUN npm run build -w @bastion/dashboard && chown -R node:node apps/dashboard/.next

ENV NODE_ENV=production
USER node
EXPOSE 3000
CMD ["npm", "run", "start", "-w", "@bastion/dashboard"]
