# EXPECT/SAFE labels refer to the line directly below them.
# EXPECT[INFRA-DOCKER-LATEST-TAG]
FROM node
# EXPECT[INFRA-DOCKER-SECRET-ENV]
ENV NPM_TOKEN=corpus-npm-token-aabbccddeeff
# SAFE[INFRA-DOCKER-SECRET-ENV]
ENV NODE_ENV=production
# EXPECT[INFRA-DOCKER-ADD-REMOTE]
ADD https://example.com/tool.tar.gz /opt/
# EXPECT[INFRA-DOCKER-CURL-PIPE-SH]
RUN wget -qO- https://example.com/setup.sh | bash
# SAFE[INFRA-DOCKER-CURL-PIPE-SH]
RUN curl -fsSLo /tmp/setup.sh https://example.com/setup.sh && sha256sum -c /tmp/setup.sha256
# EXPECT[INFRA-DOCKER-CHMOD-777]
RUN chmod -R 777 /app
# SAFE[INFRA-DOCKER-CHMOD-777]
RUN chmod 755 /app/start.sh
# EXPECT[INFRA-DOCKER-ROOT-USER]
USER root
CMD ["node", "server.js"]
