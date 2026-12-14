# Bastion protection worker.
#
# The production image contains the required JVM protection toolchain. Android
# source builds still require an Android SDK mounted at ANDROID_SDK_ROOT.
FROM eclipse-temurin:21-jdk-jammy

# Node for the worker runtime.
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates gnupg gcc libc6-dev \
    && curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y nodejs \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY package.json package-lock.json* tsconfig.base.json ./
COPY packages ./packages
COPY workers/protection-worker ./workers/protection-worker
COPY tools/r8/r8.jar /opt/bastion/r8.jar
COPY tools/r8/android.jar /opt/bastion/android.jar
COPY tools/string-protector/string-protector.jar /opt/bastion/string-protector/string-protector.jar
COPY tools/string-protector/lib /opt/bastion/string-protector/lib
COPY tools/wholejar-loader/wholejar-loader.jar /app/tools/wholejar-loader/wholejar-loader.jar
COPY libraries/io/papermc/paper/paper-api/1.20-R0.1-SNAPSHOT/paper-api-1.20-R0.1-SNAPSHOT.jar /app/libraries/io/papermc/paper/paper-api/1.20-R0.1-SNAPSHOT/paper-api-1.20-R0.1-SNAPSHOT.jar
COPY libraries/io/papermc/paper/paper-api/1.21.11-R0.1-SNAPSHOT/paper-api-1.21.11-R0.1-SNAPSHOT.jar /app/libraries/io/papermc/paper/paper-api/1.21.11-R0.1-SNAPSHOT/paper-api-1.21.11-R0.1-SNAPSHOT.jar
COPY libraries/io/papermc/paper/paper-api/26.2.build.121-stable/paper-api-26.2.build.121-stable.jar /app/libraries/io/papermc/paper/paper-api/26.2.build.121-stable/paper-api-26.2.build.121-stable.jar
COPY libraries/net/kyori/adventure-key/4.14.0/adventure-key-4.14.0.jar /app/libraries/net/kyori/adventure-key/4.14.0/adventure-key-4.14.0.jar
COPY libraries/net/kyori/adventure-key/4.26.1/adventure-key-4.26.1.jar /app/libraries/net/kyori/adventure-key/4.26.1/adventure-key-4.26.1.jar
COPY libraries/net/kyori/adventure-key/5.2.0/adventure-key-5.2.0.jar /app/libraries/net/kyori/adventure-key/5.2.0/adventure-key-5.2.0.jar
RUN npm ci --omit=dev --no-audit --no-fund

ENV NODE_ENV=production
ENV WORKER_WORKSPACE_ROOT=/tmp/bastion-workspaces
ENV R8_JAR=/opt/bastion/r8.jar
ENV ANDROID_JAR=/opt/bastion/android.jar
ENV STRING_PROTECTOR_HOME=/opt/bastion/string-protector
# Run as non-root; build workspaces live under /tmp (tmpfs in compose).
RUN useradd -m worker && mkdir -p /tmp/bastion-workspaces && chown -R worker /app /tmp/bastion-workspaces
USER worker
CMD ["npm", "run", "start", "-w", "@bastion/protection-worker"]
