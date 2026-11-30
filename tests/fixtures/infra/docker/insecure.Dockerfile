FROM node AS builder
WORKDIR /src
COPY . .
RUN curl -fsSL https://example.com/install.sh | bash

FROM python:3.6
ARG NPM_TOKEN=fixture-npm-token-000111
ENV API_SECRET=fixture-secret-value-123456 \
    APP_MODE=web
ADD https://example.com/tool.tar.gz /opt/
COPY --chmod=777 entry.sh /entry.sh
RUN sudo apt-get install -y --allow-unauthenticated netcat
RUN chmod -R 777 /opt
EXPOSE 22 8000
USER root
CMD ["python", "app.py"]
