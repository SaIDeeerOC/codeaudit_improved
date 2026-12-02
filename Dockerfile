# Собирается один раз во внутреннем зеркале; дальше работает без интернета.
FROM python:3.12-slim

# Аргумент сборки: установить внешние анализаторы (ruff, bandit, semgrep).
# По умолчанию false — образ работает только со встроенными сканерами (оффлайн-режим).
# Для установки: docker build --build-arg INSTALL_ANALYZERS=true -t codeaudit .
ARG INSTALL_ANALYZERS=false

RUN apt-get update && apt-get install -y --no-install-recommends git shellcheck curl \
    && rm -rf /var/lib/apt/lists/*

RUN if [ "$INSTALL_ANALYZERS" = "true" ]; then \
        pip install --no-cache-dir ruff bandit semgrep; \
    fi
# gitleaks: положить бинарник из внутреннего хранилища
# COPY gitleaks /usr/local/bin/gitleaks
WORKDIR /app
COPY pipeline.py config.toml ./
COPY codeaudit ./codeaudit
COPY semgrep-rules ./semgrep-rules
ENTRYPOINT ["python3", "/app/pipeline.py"]
CMD ["/repo", "--out", "/report", "--config", "/app/config.toml"]
