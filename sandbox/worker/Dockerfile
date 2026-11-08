# CAKRA SIAGA sandbox worker — isolated static-analysis container.
# Runs as non-root, no network, read-only. Single-shot per invocation.
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    PYTHONDONTWRITEBYTECODE=1 \
    GARUDA_SANDBOX_RULES=/opt/garuda-sandbox/rules

# non-root user + deep-analysis tools (binutils untuk objdump/readelf/nm, binwalk)
RUN apt-get update && apt-get install -y --no-install-recommends \
     binutils binwalk libfuzzy-dev strace file upx-ucl g++ \
  && (apt-get install -y --no-install-recommends radare2 || \
      (python3 -c "import urllib.request; urllib.request.urlretrieve('https://github.com/radareorg/radare2/releases/download/5.9.8/radare2_5.9.8_amd64.deb', '/tmp/radare2.deb')" \
       && apt-get install -y /tmp/radare2.deb && rm /tmp/radare2.deb)) \
  && rm -rf /var/lib/apt/lists/* \
 && (pip install --no-cache-dir ssdeep || true) \
 && (pip install --no-cache-dir tlsh || true) \
  && (pip install --no-cache-dir pefile || true) \
  && pip install --no-cache-dir flare-capa==9.4.0 flare-floss==3.2.0 \
  && mkdir -p /opt/capa-rules \
  && python3 -c "import urllib.request; urllib.request.urlretrieve('https://github.com/mandiant/capa-rules/archive/refs/tags/v9.4.0.tar.gz', '/tmp/capa-rules.tgz')" \
  && tar -xzf /tmp/capa-rules.tgz -C /tmp \
  && cp -a /tmp/capa-rules-9.4.0/. /opt/capa-rules/ \
  && rm -rf /tmp/capa-rules.tgz /tmp/capa-rules-9.4.0 \
 && groupadd -r sandbox && useradd -r -g sandbox -u 10001 sandbox \
 && mkdir -p /opt/garuda-sandbox/rules /work \
 && chown -R sandbox:sandbox /opt/garuda-sandbox /work

RUN mkdir -p /home/sandbox/.local/lib/capa/sigs \
 && python3 -c "import urllib.request; from pathlib import Path; names=['1_flare_msvc_rtf_32_64.sig','2_flare_msvc_atlmfc_32_64.sig','3_flare_common_libs.sig']; [urllib.request.urlretrieve('https://raw.githubusercontent.com/mandiant/capa/v9.4.0/sigs/'+n, '/home/sandbox/.local/lib/capa/sigs/'+n) for n in names]" \
 && ln -s /home/sandbox/.local/lib/capa/sigs /usr/local/lib/python3.11/site-packages/sigs \
 && chown -R sandbox:sandbox /home/sandbox

WORKDIR /work
COPY --chown=sandbox:sandbox worker/garuda_static /work/garuda_static
COPY --chown=sandbox:sandbox worker/garuda_dynamic /work/garuda_dynamic
COPY --chown=sandbox:sandbox rules /opt/garuda-sandbox/rules

USER sandbox
# no network, no privilege escalation — enforced at runtime via docker flags
ENTRYPOINT ["python3", "-m", "garuda_static.main"]
