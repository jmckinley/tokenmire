FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f

WORKDIR /app
COPY --chown=node:node package.json ./
COPY --chown=node:node src ./src

ENV PORT=8787

USER node
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 CMD ["node","src/healthcheck.ts"]
CMD ["node", "src/server.ts"]
