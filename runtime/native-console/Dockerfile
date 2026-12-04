FROM node:24-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN npm install --global @openai/codex@0.163.0 && npm cache clean --force
COPY server.mjs health.mjs /opt/broker/
USER node
EXPOSE 8080
ENTRYPOINT ["node", "/opt/broker/server.mjs"]
