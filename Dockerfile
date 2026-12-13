# Etape 1 : installer les dependances. pip et son cache restent ici.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS build
COPY requirements-prod.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements-prod.txt

# Etape 2 : image livree, meme version de Python que tests.yml.
# Le digest fige l'image : une etiquette seule peut changer de contenu.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UVICORN_HOST=0.0.0.0 \
    UVICORN_PORT=8000
WORKDIR /app
COPY --from=build /install /usr/local
COPY app ./app

# Corrige les paquets systeme, puis retire ce qui servirait a un attaquant.
# Le shell part en dernier : plus aucun RUN n'est possible ensuite.
# La base dpkg reste : sans elle, Trivy ne verrait plus les paquets (faux vert).
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/* \
    && pip uninstall -y pip && rm -rf /usr/local/lib/python3.12/ensurepip \
    && rm -f /usr/bin/apt* /usr/bin/perl* /bin/bash /bin/dash /bin/sh

USER 65532:65532
EXPOSE 8000

# Forme JSON obligatoire : sans shell, la forme texte ne marcherait pas.
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s CMD ["python", "-c", "import os, urllib.request as u; u.urlopen('http://127.0.0.1:' + os.environ['UVICORN_PORT'] + '/health', timeout=2)"]
CMD ["python", "-m", "uvicorn", "app.main:app"]
