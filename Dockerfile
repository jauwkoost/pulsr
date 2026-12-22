FROM python:3.12-alpine
WORKDIR /app
COPY requirements.txt /tmp/requirements.txt
RUN apk add --no-cache util-linux-misc smartmontools && pip install --no-cache-dir -r /tmp/requirements.txt
COPY app/ /app/
ENV PYTHONUNBUFFERED=1 PULSR_DATA=/data
CMD ["python", "/app/pulsr.py"]
