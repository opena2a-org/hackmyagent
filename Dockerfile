# Runs the hackmyagent CLI from this checkout in a container, as the unprivileged `node` user,
# so a scan reads only what is mounted into it.
#
#   docker build -t hackmyagent .
#   docker run --rm --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
#     -v "$PWD":/scan:ro hackmyagent secure /scan
#
# The npm package is the supported install; this image builds the same `dist` from source.
FROM node:22.20.0-bookworm-slim AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY tsconfig.json ./
COPY src ./src
RUN npm run build && npm prune --omit=dev --no-audit --no-fund

FROM node:22.20.0-bookworm-slim
ENV NODE_ENV=production \
    npm_config_update_notifier=false
WORKDIR /app
COPY --from=build --chown=node:node /src/package.json ./package.json
COPY --from=build --chown=node:node /src/node_modules ./node_modules
COPY --from=build --chown=node:node /src/dist ./dist
COPY --chown=node:node README.md LICENSE ./
USER node
WORKDIR /scan
ENTRYPOINT ["node", "/app/dist/cli.js"]
CMD ["--help"]
