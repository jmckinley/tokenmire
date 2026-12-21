FROM node:24-alpine

WORKDIR /app
COPY package.json ./
COPY src ./src

ENV PORT=8787
ENV TARPIT_SEED="replace-with-unique-seed"
ENV DRIP_DELAY_MS=150

EXPOSE 8787
CMD ["node", "src/server.ts"]
