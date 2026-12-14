FROM python:3.12-slim
WORKDIR /srv
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
COPY requirements.lock .
RUN python -m pip install --disable-pip-version-check --no-cache-dir --only-binary=:all: -r requirements.lock && python -m pip check
COPY --chmod=0444 gate.py bridge.py configure.py alerts.py review.py ./
USER 10001:10001
CMD ["python", "bridge.py"]
