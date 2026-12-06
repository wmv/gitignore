FROM python:3.12-slim
RUN useradd -m -u 10001 radar
WORKDIR /app
COPY radar.py /app/
COPY targets /app/targets
USER radar
ENTRYPOINT ["python", "-I", "/app/radar.py"]
