FROM python:3.4.10-slim-stretch

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

RUN useradd --system --create-home app && chown app:app /app
COPY --chown=app:app . .
USER app

EXPOSE 8000
CMD ["sh", "docker/entrypoint.sh"]
