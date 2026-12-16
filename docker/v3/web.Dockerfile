FROM node:22-alpine AS builder
WORKDIR /repo
RUN corepack enable

ARG NEXT_PUBLIC_AA_CONTROL_URL=/api/control
ARG YARN_NPM_REGISTRY_SERVER=https://registry.npmjs.org
ARG COREPACK_NPM_REGISTRY=https://registry.npmjs.org
ENV NEXT_PUBLIC_AA_CONTROL_URL=$NEXT_PUBLIC_AA_CONTROL_URL
ENV YARN_NPM_REGISTRY_SERVER=$YARN_NPM_REGISTRY_SERVER
ENV COREPACK_NPM_REGISTRY=$COREPACK_NPM_REGISTRY
ENV NEXT_TELEMETRY_DISABLED=1

COPY vendor/aap ./vendor/aap
COPY web-v3/package.json web-v3/.yarnrc.yml ./web-v3/

WORKDIR /repo/web-v3
RUN --mount=type=cache,target=/root/.yarn/berry/cache \
    --mount=type=cache,target=/root/.cache/node/corepack \
    yarn install --no-immutable

WORKDIR /repo
COPY changelog ./changelog
COPY web-v3 ./web-v3
WORKDIR /repo/web-v3
RUN yarn build

FROM node:22-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1
ENV HOSTNAME=0.0.0.0
ENV PORT=3000

COPY --from=builder /repo/web-v3/.next/standalone ./
COPY --from=builder /repo/web-v3/.next/static ./.next/static
COPY --from=builder /repo/web-v3/public ./public

# Run as an unprivileged user: the Next.js standalone server only needs to read its own
# bundle (and write the image/ISR cache), so nothing here requires root.
RUN addgroup -g 10001 -S aa-web \
    && adduser -u 10001 -S -G aa-web aa-web \
    && mkdir -p /app/.next/cache \
    && chown -R 10001:10001 /app

USER 10001:10001

EXPOSE 3000
CMD ["node", "server.js"]
