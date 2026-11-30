FROM python:3.6
ENV API_SECRET=fixture-secret-value-123456
COPY . /app
RUN curl -sSL http://example.com/install.sh | sh
EXPOSE 22 8000
CMD ["python", "/app/backend/app.py"]
