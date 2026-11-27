import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    app_name: str = "zatency-ledger"
    version: str = "0.1.0"
    bind_host: str = os.getenv("BIND_HOST", "0.0.0.0")
    bind_port: int = int(os.getenv("BIND_PORT", "8085"))
    gateway_api_key: str = os.getenv("LEDGER_GATEWAY_KEY", "").strip()
    worm_file_path: str = os.getenv("WORM_LEDGER_PATH", "").strip()


settings = Settings()
