FROM nginx/nginx-unprivileged:1.30-alpine

COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY index.html app.js config.js style.css /usr/share/nginx/html/

USER 101

EXPOSE 8080
