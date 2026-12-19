FROM python:3.12-slim
WORKDIR /srv
COPY app/ /srv/
ENV PYTHONUNBUFFERED=1 DATA_DIR=/data PORT=8080
VOLUME /data
CMD ["python", "server.py"]
