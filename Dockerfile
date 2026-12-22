# Web-Shield image: one image for every project; behaviour comes from config + environment.
FROM node:22-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev

FROM node:22-alpine
ENV NODE_ENV=production
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY package.json server.js config.json schema.sql ./
COPY modules ./modules
COPY public ./public
# Pre-built React dashboard (run `npm run build` in admin-ui/ first); the plain page in public/ is the fallback.
COPY admin-ui/dist ./admin-ui/dist
# Run as the unprivileged "node" user that ships with the image.
USER node
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=15s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.SHIELD_LISTEN_PORT||8080)+'/_shield/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "server.js"]
