FROM node:24-alpine

WORKDIR /app
COPY --chown=node:node package.json ./
COPY --chown=node:node src ./src

ENV PORT=8787
ENV DRIP_DELAY_MS=150

USER node
EXPOSE 8787
CMD ["node", "src/server.ts"]
