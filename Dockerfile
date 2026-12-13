FROM node:24-alpine@sha256:8a32c8cf649a49915a66e81e7a609223c708d0adabf288ee3f4077d765542f85

ENV NODE_ENV=production \
    PORT=15340 \
    OC_RELAY_BIND_HOST=0.0.0.0 \
    OC_RELAY_STATE_FILE=/data/relay-state.json

WORKDIR /app
COPY --chown=node:node package.json ./
COPY --chown=node:node src ./src
RUN mkdir -p /data && chown node:node /data
USER node
EXPOSE 15340
CMD ["node", "src/server.js"]
