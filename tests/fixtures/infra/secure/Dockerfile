FROM python:3.13-slim@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
COPY . /app
RUN --mount=type=secret,id=pip pip install -r /app/requirements.txt
USER 10001
CMD ["python", "/app/main.py"]
