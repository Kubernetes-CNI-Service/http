FROM --platform=linux/amd64 ubuntu:24.04

LABEL com.nvidia.http-ztp.image="true" \
      com.nvidia.http-ztp.image-flavor="generic" \
      com.nvidia.http-ztp.image-version="v3.1.22" \
      com.nvidia.http-ztp.base-os="ubuntu-24.04" \
      com.nvidia.http-ztp.arch="amd64"

ARG DEBIAN_FRONTEND=noninteractive
ENV HTTP_ZTP_ROOT=/srv/http-ztp \
    HTTP_ZTP_RUNTIME_BACKEND=supervisor \
    PATH=/opt/http-ztp/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d \
    && chmod 0755 /usr/sbin/policy-rc.d \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        apache2 \
        apache2-utils \
        ca-certificates \
        curl \
        git \
        nodejs \
        graphviz \
        iproute2 \
        iputils-ping \
        isc-dhcp-server \
        jq \
        logrotate \
        openssh-client \
        procps \
        python3 \
        python3-dateutil \
        python3-et-xmlfile \
        python3-markupsafe \
        python3-numpy \
        python3-tz \
        python3-venv \
        rsync \
        rsyslog \
        sshpass \
        supervisor \
        tar \
        tzdata \
        unzip \
        util-linux \
        whois \
    && command -v ip >/dev/null \
    && command -v ss >/dev/null \
    && command -v ssh >/dev/null \
    && command -v mkpasswd >/dev/null \
    && command -v htpasswd >/dev/null \
    && test "$(getent group www-data | cut -d: -f3)" = 33 \
    && rm -rf /var/lib/apt/lists/* \
    && a2dissite 000-default \
    && a2enmod auth_basic authn_file authn_core authz_user authz_core env alias cgid headers \
    && a2enconf serve-cgi-bin \
    && printf '# Exact listeners are dynamically rendered by docker/entrypoint.py.\n' \
        > /etc/apache2/ports.conf \
    && install -d -o root -g root -m 0755 \
        /srv/http-ztp \
        /srv/http-ztp/image \
        /srv/http-ztp/firmware \
        /usr/local/lib/http-ztp \
        /var/lib/dhcp \
        /var/spool/rsyslog \
    && install -d -o root -g root -m 0700 \
        /opt/http-ztp \
        /run/http-ztp \
        /var/lib/http-ztp \
    && install -d -o root -g www-data -m 0750 /etc/http-ztp \
    && install -d -o root -g root -m 0755 /var/lib/http-ztp-monitor-auth \
    && install -d -o root -g root -m 0750 /var/log/http-ztp /var/log/http-ztp/apache2

COPY . /srv/http-ztp/

RUN python3 -m venv --system-site-packages /opt/http-ztp/venv \
    && /opt/http-ztp/venv/bin/python -m pip install --no-cache-dir --only-binary=:all: --no-deps \
        -r /srv/http-ztp/requirements-dev.txt \
    && /opt/http-ztp/venv/bin/python -m pip install --no-cache-dir --only-binary=:all: --no-deps --require-hashes \
        -r /srv/http-ztp/infra/requirements-issue-tracker-engine.txt \
    && /opt/http-ztp/venv/bin/python -m pip install --no-cache-dir --only-binary=:all: --no-deps --require-hashes \
        -r /srv/http-ztp/infra/requirements-ibsw-upgrade.txt \
    && passlib_ver="$(python3 -c 'import json; f = open("/srv/http-ztp/infra/dependencies.json", encoding="utf-8"); print(json.load(f)["python_distributions"]["passlib"]["version"])')" \
    && test -n "$passlib_ver" \
    && /opt/http-ztp/venv/bin/python -m pip install --no-cache-dir --only-binary=:all: --no-deps \
        "passlib==${passlib_ver}" \
    && /opt/http-ztp/venv/bin/python /srv/http-ztp/infra/deps.py check --target container \
    && install -o root -g root -m 0755 \
        /srv/http-ztp/tools/control-auth.py \
        /usr/local/lib/http-ztp/control-auth.py \
    && install -o root -g root -m 0644 \
        /srv/http-ztp/tools/control_auth.py \
        /usr/local/lib/http-ztp/control_auth.py \
    && install -o root -g root -m 0755 \
        /srv/http-ztp/tools/control-auth.py \
        /opt/http-ztp/control-auth.py \
    && install -o root -g root -m 0644 \
        /srv/http-ztp/tools/control_auth.py \
        /opt/http-ztp/control_auth.py \
    && chmod 0755 /srv/http-ztp/docker/entrypoint.py /srv/http-ztp/docker/healthcheck.py \
    && install -o root -g root -m 0644 /srv/http-ztp/docker/supervisord.conf /etc/supervisor/supervisord.conf \
    && install -o root -g root -m 0644 /srv/http-ztp/docker/rsyslog-dhcp.conf /etc/rsyslog.d/10-http-ztp-dhcp.conf \
    && install -o root -g root -m 0644 /srv/http-ztp/docker/logrotate-http-ztp.conf /etc/logrotate.d/http-ztp \
    && /opt/http-ztp/venv/bin/python /srv/http-ztp/infra/apache/boundary.py --http-root /srv/http-ztp \
        > /etc/apache2/conf-enabled/http-ztp-public-boundary.conf \
    && chmod 0644 /etc/apache2/conf-enabled/http-ztp-public-boundary.conf

WORKDIR /srv/http-ztp
USER root

HEALTHCHECK --interval=30s --timeout=15s --start-period=30s --retries=3 \
    CMD ["/srv/http-ztp/docker/healthcheck.py"]

ENTRYPOINT ["/srv/http-ztp/docker/entrypoint.py"]
CMD ["serve"]
