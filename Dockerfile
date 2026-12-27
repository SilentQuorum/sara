# syntax=docker/dockerfile:1
# The dashboard, the CLI and the scanners they drive, for amd64 and arm64.
# Go scanners are built from source at pinned commits, with dependencies raised to their
# latest releases. Prebuilt binaries are checked by SHA-256. The base images are pinned by
# digest, and Debian packages are not, so a rebuild picks up their security fixes.

FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS scanners
ARG TARGETARCH
COPY tools/scanner-sources.txt tools/build-scanners.sh /src/
RUN GOARCH="$TARGETARCH" sh /src/build-scanners.sh /out

FROM python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f AS fetch
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates unzip
COPY tools/container-binaries.txt /tmp/
WORKDIR /out
RUN set -eu; cd /tmp; grep "^$TARGETARCH " container-binaries.txt > list; \
    awk '{print "url = " $4 "\noutput = " $2 ".pkg"}' list | curl -fsSL --retry 3 --parallel --fail-early --config -; \
    awk '{print $3 "  " $2 ".pkg"}' list | sha256sum -c -; \
    while read -r _ name _ url; do \
      case "$url" in *.zip) unzip -q "$name.pkg" "$name" -d /out ;; *) tar xzf "$name.pkg" -C /out "$name" ;; esac; \
    done < list; \
    chmod 755 /out/*
ADD --checksum=sha256:47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a --chmod=644 \
  https://raw.githubusercontent.com/danielmiessler/SecLists/0c618cfc28d1e68811b95c61cc9ab05bc10b0a02/Discovery/Web-Content/common.txt /common.txt
# Only the detection folders the nuclei wrapper uses.
ADD https://github.com/projectdiscovery/nuclei-templates.git#v10.5.4 /templates
RUN mkdir -p /keep/http \
 && cd /templates \
 && mv network ssl dns helpers /keep/ \
 && mv http/exposures http/misconfiguration http/technologies http/takeovers http/cves /keep/http/

FROM python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
RUN apt-get update \
 && apt-get install -y --no-install-recommends nmap bind9-dnsutils whatweb ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10001 sara \
 && install -d -o sara -g sara -m 700 /data
COPY tools/system-requirements.lock /tmp/
RUN python -m pip install --no-cache-dir --require-hashes -r /tmp/system-requirements.lock \
 && rm /tmp/system-requirements.lock \
 && rm -f "$(python -c 'import ensurepip, os; print(os.path.join(os.path.dirname(ensurepip.__file__), "_bundled"))')"/*.whl
COPY tools/container-requirements.lock /tmp/
RUN python -m venv /opt/pytools \
 && /opt/pytools/bin/pip install --no-cache-dir --require-hashes -r /tmp/container-requirements.lock \
 && rm /tmp/container-requirements.lock \
 && ln -s /opt/pytools/bin/wafw00f /opt/pytools/bin/arjun /opt/pytools/bin/dnstwist /usr/local/bin/
COPY --from=fetch /out/ /usr/local/bin/
COPY --from=scanners /out/ /usr/local/bin/
COPY --from=fetch /common.txt /app/tools/wordlists/common.txt
COPY --from=fetch --chown=sara:sara /keep /home/sara/nuclei-templates
WORKDIR /app
COPY sara ./sara
COPY ui ./ui
COPY config/scope.demo.json config/scope.example.json ./config/
COPY server.py run.py README.md SECURITY.md CHANGELOG.md LICENSE NOTICE ./
ENV SARA_HOME=/data SARA_LOG_FORMAT=json PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER sara
VOLUME /data
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8787/healthz', timeout=4)"]
# Refuses to start unless SARA_TOKEN (16+ characters) is set.
CMD ["python", "server.py", "--host", "0.0.0.0"]
