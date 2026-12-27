FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33

WORKDIR /app
COPY --chown=node:node package.json ./
COPY --chown=node:node src ./src

ENV PORT=8787

USER node
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 CMD ["node","src/healthcheck.ts"]
CMD ["node", "src/server.ts"]
