FROM python:latest
ARG DB_PASSWORD=placeholder-for-build
ADD https://get.example.net/tool.tar.gz /opt/
COPY . /app
CMD ["python", "/app/main.py"]
