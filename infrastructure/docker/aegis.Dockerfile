FROM node:22-bookworm-slim AS java-build
RUN apt-get update && apt-get install -y --no-install-recommends openjdk-17-jdk-headless curl ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY tools/sentinel-analyzer tools/sentinel-analyzer
COPY tools/aegis-analyzer tools/aegis-analyzer
COPY infrastructure/scripts/setup-sentinel.sh infrastructure/scripts/setup-sentinel.sh
RUN bash infrastructure/scripts/setup-sentinel.sh && sh tools/aegis-analyzer/build.sh

FROM node:22-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends openjdk-17-jdk-headless && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY package.json package-lock.json tsconfig.base.json ./
COPY packages ./packages
COPY workers/sentinel-worker/package.json ./workers/sentinel-worker/package.json
COPY workers/sentinel-parser/package.json ./workers/sentinel-parser/package.json
COPY workers/protection-worker/package.json ./workers/protection-worker/package.json
COPY apps/api/package.json ./apps/api/package.json
COPY apps/dashboard/package.json ./apps/dashboard/package.json
COPY apps/docs/package.json ./apps/docs/package.json
COPY cli/package.json ./cli/package.json
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund --workspace @bastion/aegis --include-workspace-root=false
COPY --from=java-build /src/tools/aegis-analyzer/aegis-analyzer.jar /app/tools/aegis-analyzer/aegis-analyzer.jar
COPY --from=java-build /src/tools/sentinel-analyzer/sentinel-analyzer.jar /app/tools/sentinel-analyzer/sentinel-analyzer.jar
COPY --from=java-build /src/tools/sentinel-analyzer/lib /app/tools/sentinel-analyzer/lib
COPY tools/aegis-scan.ts /app/tools/aegis-scan.ts
COPY tools/aegis-hosted-scan.ts /app/tools/aegis-hosted-scan.ts
COPY tools/aegis-container-check.mjs /app/tools/aegis-container-check.mjs
ENV NODE_ENV=production AEGIS_SANDBOX=container
ENV SENTINEL_PARSER_SERVICE=true SENTINEL_ANALYZER_SANDBOX=container SENTINEL_TOOL_HOME=/app/tools/sentinel-analyzer SENTINEL_ASM_HOME=/app/tools/sentinel-analyzer/lib/*
USER node
ENTRYPOINT ["node", "--import", "tsx", "tools/aegis-scan.ts"]
