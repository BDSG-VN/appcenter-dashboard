FROM node:24.24.0-bookworm-slim@sha256:1e2a191da7ef812346099744c3eabe9206ad21fdde53e9c2f5d2eaa76aeb60e0
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund
COPY server.mjs store.mjs auth.mjs import-drafts.mjs catalog-draft-import.json ./
COPY public/ ./public/
RUN mkdir -p /var/lib/bdsg-developer && chown node:node /var/lib/bdsg-developer && chmod 700 /var/lib/bdsg-developer
USER node
ENV BDSG_DEVELOPER_STATE=/var/lib/bdsg-developer BDSG_DEVELOPER_PORT=4177 BDSG_ALLOW_LOCKED_CONTAINER_BIND=1
EXPOSE 4177
HEALTHCHECK --interval=30s --timeout=3s CMD ["node","-e","fetch('http://127.0.0.1:4177/_health').then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))"]
CMD ["node","server.mjs"]