FROM ghcr.io/home-assistant/base-python:3.13-alpine3.22

LABEL org.opencontainers.image.title="HA Panel Agent" \
      org.opencontainers.image.source="https://github.com/lukaszlegeza/HA-Panel-adon"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN apk add --no-cache libffi openssl \
    && pip install --no-cache-dir --prefer-binary -r /app/requirements.txt

COPY rootfs/app /app/ha_panel_addon
COPY rootfs/run.sh /run.sh
RUN chmod a+x /run.sh

CMD [ "/run.sh" ]
