import os

APP_NAME = "PayFlow Merchant API (Intentionally Insecure Lab)"
APP_VERSION = "1.0.0"
DATABASE_PATH = os.getenv("PAYFLOW_DB_PATH", "/tmp/payflow.db")

# Secrets lus dans l'environnement : jamais de valeur par defaut en dur.
# None si la variable est absente (aucune route ne les utilise aujourd'hui).
JWT_SIGNING_KEY = os.getenv("JWT_SIGNING_KEY")
STRIPE_WEBHOOK_SECRET = os.getenv("STRIPE_WEBHOOK_SECRET")
