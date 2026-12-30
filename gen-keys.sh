python3 - <<'PY'
import secrets
print(f"SAFEWATCH_JWT_SECRET={secrets.token_hex(32)}")
print(f"SAFEWATCH_API_KEY={secrets.token_hex(24)}")
PY
