FROM python:3.13-alpine3.25
RUN apk add --no-cache iptables iproute2 conntrack-tools && pip install --no-cache-dir aiohttp==3.14.5
COPY bridge /app/bridge
WORKDIR /app
CMD ["python3", "-u", "-m", "bridge"]
