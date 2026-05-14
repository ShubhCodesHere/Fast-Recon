FROM golang:1.24-bookworm AS tools

ENV GOTOOLCHAIN=auto

RUN go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest && \
    go install -v github.com/projectdiscovery/httpx/cmd/httpx@v1.6.9

FROM python:3.11-slim-bookworm

LABEL maintainer="@Shubhhacksu"
LABEL description="Fast-Recon Framework - Cloud Asset Monitoring Pipeline"

COPY --from=tools /go/bin/subfinder /usr/local/bin/subfinder
COPY --from=tools /go/bin/httpx /usr/local/bin/httpx

RUN apt-get update && \
    apt-get install -y --no-install-recommends dnsutils && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
RUN pip install --no-cache-dir -e .

RUN mkdir -p /data/output

ENV PYTHONUNBUFFERED=1

EXPOSE 8787

ENTRYPOINT ["python", "-m", "fast_recon"]
CMD ["dashboard", "--host", "0.0.0.0"]
