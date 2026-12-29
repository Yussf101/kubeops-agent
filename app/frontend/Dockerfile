FROM nginx/nginx-unprivileged:1.30-alpine

USER root
RUN apk upgrade --no-cache
USER 101

COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY index.html app.js config.js style.css /usr/share/nginx/html/

EXPOSE 8080
