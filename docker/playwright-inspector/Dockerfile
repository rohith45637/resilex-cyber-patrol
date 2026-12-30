FROM mcr.microsoft.com/playwright/python:v1.66.1-noble

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN pip install --no-cache-dir --break-system-packages playwright==1.50.0

COPY inspect_page.py /app/inspect_page.py

RUN chmod 555 /app/inspect_page.py \
    && mkdir -p /output \
    && chown -R pwuser:pwuser /app /output

USER pwuser

ENTRYPOINT ["python3", "/app/inspect_page.py"]
