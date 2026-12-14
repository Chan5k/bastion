FROM node:22-bookworm-slim AS java-build
RUN apt-get update && apt-get install -y --no-install-recommends openjdk-17-jdk-headless curl ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY tools/sentinel-analyzer tools/sentinel-analyzer
COPY infrastructure/scripts/setup-sentinel.sh infrastructure/scripts/setup-sentinel.sh
RUN bash infrastructure/scripts/setup-sentinel.sh

FROM node:22-bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends openjdk-17-jdk-headless bubblewrap && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY package.json package-lock.json tsconfig.base.json ./
COPY packages ./packages
COPY workers/sentinel-worker ./workers/sentinel-worker
COPY workers/sentinel-parser/package.json ./workers/sentinel-parser/package.json
COPY apps/api/package.json ./apps/api/package.json
COPY apps/dashboard/package.json ./apps/dashboard/package.json
COPY apps/docs/package.json ./apps/docs/package.json
COPY workers/protection-worker/package.json ./workers/protection-worker/package.json
COPY cli/package.json ./cli/package.json
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund
COPY --from=java-build /src/tools/sentinel-analyzer/sentinel-analyzer.jar /opt/sentinel/sentinel-analyzer.jar
COPY --from=java-build /src/tools/sentinel-analyzer/lib /opt/sentinel-asm
ENV NODE_ENV=production SENTINEL_TOOL_HOME=/opt/sentinel SENTINEL_ASM_HOME=/opt/sentinel-asm/* SENTINEL_ANALYZER_SANDBOX=bwrap
USER node
HEALTHCHECK --interval=30s --timeout=5s CMD node -e "const p=require('node:path').join(require('node:os').tmpdir(),'bastion-sentinel-health.json');const s=JSON.parse(require('node:fs').readFileSync(p));process.exit(Date.now()-s.at<180000?0:1)"
CMD ["npm","run","start","-w","@bastion/sentinel-worker"]

FROM runtime AS parser
COPY --chown=node:node workers/sentinel-parser /app/workers/sentinel-parser
ENV SENTINEL_PARSER_SERVICE=true SENTINEL_ANALYZER_SANDBOX=container SENTINEL_ENABLED=false
EXPOSE 4200
HEALTHCHECK --interval=30s --timeout=5s CMD node -e "fetch('http://localhost:4200/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node","--import","tsx","workers/sentinel-parser/src/main.ts"]

FROM runtime AS worker
