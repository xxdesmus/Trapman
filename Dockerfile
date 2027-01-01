# Node's active LTS line.
FROM node:24-alpine
WORKDIR /app
# The code belongs to root and is only read by the service user.
COPY package.json LICENSE NOTICE ./
COPY src ./src
# The data folder holds the secret, the log and the captures: the service user only.
# A local checkout can use umask 007; COPY preserves those permissions.
RUN chmod -R a+rX,go-w /app && mkdir -m 0700 /data && chown node:node /data
# Numeric, so a runtime that requires a non-root user (runAsNonRoot) can check it.
USER 1000:1000
# The dashboard listens on every interface of the container only so that a published
# port reaches it; compose.yml publishes it on the host's loopback alone.
ENV TRAP_HOST=0.0.0.0 DASH_HOST=0.0.0.0 DASH_ALLOW_NONLOCAL=1 TRAP_DATA_DIR=/data
VOLUME /data
EXPOSE 8088 9091
# umask 077: whatever it writes into /data is for the service user alone.
CMD ["sh", "-c", "umask 077 && exec node src/main.js"]
