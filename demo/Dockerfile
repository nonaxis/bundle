FROM python:3.12-slim

WORKDIR /app

RUN pip install --no-cache-dir httpx

COPY demo_agent.py .

CMD ["python", "-u", "demo_agent.py"]
