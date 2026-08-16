FROM python:3.9-slim

WORKDIR /app

# Copy requirements first for better caching
COPY requirements.txt .

# Install dependencies with timeout and retry
RUN pip install --timeout 300 --retries 5 -r requirements.txt

COPY . .

EXPOSE 5002

CMD ["python", "app.py"]