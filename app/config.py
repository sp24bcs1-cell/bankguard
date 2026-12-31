"""All settings come from environment variables / .env, never from the code."""
import os
from dotenv import load_dotenv

load_dotenv()

SECRET_KEY = os.getenv("SECRET_KEY", "")
if len(SECRET_KEY) < 32:
    raise RuntimeError("SECRET_KEY is missing or too short. Add it to your .env file (see README).")

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///bankguard.db")

# When "1", the API trusts the x-client-ip / x-device / x-country headers so that our own
# simulator can pretend to be many different clients. Must stay off anywhere real.
SIMULATION_MODE = os.getenv("SIMULATION_MODE") == "1"

# Optional. Without a key, incident reports use the built-in template.
GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")
GROQ_MODEL = os.getenv("GROQ_MODEL", "openai/gpt-oss-20b")

# The background check that acts when no analyst answers (app/guard.py). Only the tests turn it off.
GUARD = os.getenv("GUARD", "1") == "1"

# Protection against floods of requests (app/shield.py). Only simulator/flood.py turns it off, to compare.
SHIELD = os.getenv("SHIELD", "1") == "1"
