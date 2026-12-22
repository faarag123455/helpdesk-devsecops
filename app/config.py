
import os


class Config:
    SECRET_KEY = os.environ["SECRET_KEY"]
    API_TOKEN = os.environ["API_TOKEN"]
    GRAFANA_WEBHOOK_TOKEN = os.environ.get("GRAFANA_WEBHOOK_TOKEN", "")
    DB_HOST = os.environ["DB_HOST"]
    DB_PORT = int(os.environ["DB_PORT"])
    DB_NAME = os.environ["DB_NAME"]
    DB_USER = os.environ["DB_USER"]
    DB_PASSWORD = os.environ["DB_PASSWORD"]
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = False
