FROM python:3.12-alpine

# scapy needs libpcap at runtime for L2 sniffing; tcpdump is handy for debugging
RUN apk add --no-cache libpcap tcpdump

WORKDIR /attack
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY attack.py /attack/attack.py
COPY fake_site /fake_site

# Run the phishing webserver in the background, then the spoofing engine in the foreground.
# `exec` so signals propagate to attack.py.
CMD ["sh", "-c", "python3 -u -m http.server 80 --directory /fake_site & exec python3 -u /attack/attack.py"]
