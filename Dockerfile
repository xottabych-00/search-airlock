FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt && test -s /usr/local/bin/uvicorn && python -m uvicorn --version

COPY main.py .
COPY https_fetcher.py .
COPY text_extractor.py .

USER 65532:65532

EXPOSE 8080

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8080"]