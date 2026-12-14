# IaC/container bait for the benchmark (trivy config). Exercised only when trivy is installed.
FROM node:18
USER root
ADD https://example.com/app.tar.gz /app/
RUN chmod -R 777 /app
CMD ["node", "src/handler.js"]
