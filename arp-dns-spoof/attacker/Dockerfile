FROM python:3.12-alpine

# scapy needs libpcap for L2 sniffing; tcpdump for debugging
RUN apk add --no-cache libpcap tcpdump

WORKDIR /attack
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY attack.py /attack/attack.py
COPY fake_site /fake_site

# Phishing webserver in the background, spoofer in the foreground.
# `exec` so signals reach attack.py.
CMD ["sh", "-c", "python3 -u -m http.server 80 --directory /fake_site & exec python3 -u /attack/attack.py"]
