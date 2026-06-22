FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Alle persistenten Daten liegen unter /data/videos (Railway-Volume)
RUN mkdir -p /data/videos /data/videos/documents

ENV VIDEO_DIR=/data/videos
ENV DOC_DIR=/data/videos/documents
ENV DB_PATH=/data/videos/users.db
ENV PORT=8080

EXPOSE 8080

CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "4", "--timeout", "3600", "--graceful-timeout", "3600", "app:app"]
