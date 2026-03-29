FROM python:3.11-slim

# nmap, sslscan ve nikto (git'ten) yükle
RUN apt-get update && apt-get install -y nmap sslscan git perl && rm -rf /var/lib/apt/lists/*
RUN git clone https://github.com/sullo/nikto.git /opt/nikto && \
    ln -s /opt/nikto/program/nikto.pl /usr/local/bin/nikto

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

EXPOSE 8000

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
