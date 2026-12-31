FROM node:22.11.0-alpine@sha256:1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef

WORKDIR /app
COPY . .
RUN npm ci
CMD ["node", "server.js"]
