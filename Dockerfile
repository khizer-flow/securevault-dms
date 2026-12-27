FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY securevault/ securevault/
COPY web/ web/
COPY contracts/ contracts/
COPY benchmarks/ benchmarks/
COPY main.py .

ENV SECUREVAULT_DATA_DIR=/data
ENV PORT=8000
VOLUME ["/data"]
EXPOSE 8000

CMD ["sh", "-c", "python main.py api --host 0.0.0.0 --port ${PORT:-8000}"]
