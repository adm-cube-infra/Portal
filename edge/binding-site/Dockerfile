FROM debian:13-slim
ARG DEBIAN_MIRROR=deb.debian.org
RUN sed -i "s|http://deb.debian.org/|http://${DEBIAN_MIRROR}/|g" /etc/apt/sources.list.d/debian.sources
RUN apt-get update && apt-get install -y --no-install-recommends python3-sqlalchemy python3-pymysql python3-cryptography python3-pymongo python3-redis && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY ai.py leaf.py service.py ./
CMD ["python3","-B","service.py"]
