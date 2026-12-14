"""Load optional local settings from <project>/.env (git-ignored) into the environment."""
from pathlib import Path

try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).resolve().parent.parent / ".env", override=False)
except ImportError:  # python-dotenv is optional; real environment variables still work
    pass
