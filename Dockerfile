FROM node:22-alpine
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund
COPY api ./api
COPY server ./server
COPY scripts ./scripts
COPY sql ./sql
COPY js ./js
COPY css ./css
COPY assets ./assets
COPY releases ./releases
COPY downloads ./downloads
COPY index.html manifest.webmanifest sw.js ./
RUN node scripts/migrate.mjs || true
EXPOSE 8080
USER node
CMD ["node", "server/ws-gateway.mjs"]
