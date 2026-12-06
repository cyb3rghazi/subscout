FROM python:3.12-slim
WORKDIR /data
COPY pyproject.toml README.md LICENSE /src/
COPY src /src/src
RUN pip install --no-cache-dir "/src[shodan]" && rm -rf /src
# Results land in /data -> mount a host folder there:  docker run --rm -v "$PWD:/data" subscout scan -d example.com
ENTRYPOINT ["subscout"]
