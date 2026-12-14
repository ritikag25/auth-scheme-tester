"""
1Password CLI wrapper for retrieving JDBC auth credentials.

Expects 1Password items structured as:
  Item title: "CData-<DriverName>-<AuthScheme>"  e.g. "CData-SharePoint-OAuth"
  Fields:    property names as field labels (e.g. OAuthClientId, OAuthClientSecret, ...)

Alternatively a flat JSON file override can be used for CI/CD environments.
"""
from __future__ import annotations
import json
import logging
import os
import subprocess
from functools import lru_cache
from pathlib import Path

logger = logging.getLogger(__name__)


class CredentialNotFoundError(Exception):
    pass


_NOT_FOUND = "__op_item_not_found__"  # Sentinel: item confirmed absent in 1Password


class CredentialManager:
    def __init__(
        self,
        vault: str | None = None,
        account: str | None = None,
        override_file: str | None = None,
        op_binary: str = "op",
    ):
        self.vault = vault
        self.account = account
        self.op_binary = op_binary
        # Values are either a creds dict or the _NOT_FOUND string sentinel.
        # Negative caching prevents re-calling op for items absent from the vault.
        self._cache: dict = {}
        self._overrides: dict[str, dict[str, str]] = {}
        if override_file and Path(override_file).exists():
            with open(override_file, encoding="utf-8") as f:
                raw = json.load(f)
            # Ignore template entries (YOUR_CLIENT_ID, testuser@example.com…): using them
            # would shadow real 1Password credentials and fail every VALID case.
            self._overrides = {
                scheme: props for scheme, props in raw.items()
                if isinstance(props, dict) and not any(_is_placeholder(v) for v in props.values())
            }
            ignored = sorted(set(raw) - set(self._overrides) - {k for k in raw if k.startswith("_")})
            if ignored:
                logger.info(f"Ignoring placeholder credential overrides for: {ignored}")
            logger.info(f"Loaded credential overrides from {override_file}")

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #

    def get_credentials(self, driver_name: str, auth_scheme: str) -> dict[str, str]:
        """
        Return a dict of {property_name: value} for the given scheme.
        Checks override file first, then 1Password.
        Raises CredentialNotFoundError if not found anywhere.
        """
        key = f"{driver_name}-{auth_scheme}".lower()
        if key in self._cache:
            cached = self._cache[key]
            if cached == _NOT_FOUND:
                raise CredentialNotFoundError(
                    f"1Password item 'CData-{driver_name}-{auth_scheme}' not found (cached — won't retry)."
                )
            return cached

        # Check override file first
        if auth_scheme in self._overrides:
            logger.debug(f"Using override credentials for {auth_scheme}")
            self._cache[key] = self._overrides[auth_scheme]
            return self._cache[key]  # type: ignore[return-value]

        # Try 1Password
        item_name = f"CData-{driver_name}-{auth_scheme}"
        creds = self._fetch_from_1password(item_name)
        self._cache[key] = creds
        return creds

    def prefetch_batch(self, item_names: list[str]) -> None:
        """
        Fetch multiple 1Password items in ONE subprocess call (one auth prompt).

        Caches both hits and misses. After calling this, get_credentials() will
        return from cache for all requested schemes — no further op calls needed.

        item_names should be in "CData-<Driver>-<Scheme>" format so cache keys
        can be derived from the title. Items that don't exist are cached as
        _NOT_FOUND so get_credentials() raises immediately without retrying op.
        """
        # Only fetch items not already in cache
        uncached = [n for n in item_names if self._item_cache_key(n) not in self._cache]
        if not uncached:
            return

        cmd = [self.op_binary, "item", "get"] + uncached + ["--format=json"]
        if self.vault:
            cmd += ["--vault", self.vault]
        if self.account:
            cmd += ["--account", self.account]

        found_titles: set[str] = set()
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            stdout = result.stdout.strip()
            if stdout:
                raw = json.loads(stdout)
                for item in (raw if isinstance(raw, list) else [raw]):
                    title = item.get("title", "")
                    found_titles.add(title)
                    key = self._item_cache_key(title)
                    creds = {
                        f["label"]: f.get("value", "")
                        for f in item.get("fields", [])
                        if f.get("label") and f.get("value")
                    }
                    self._cache[key] = creds
                    logger.debug(f"Batch-cached {len(creds)} fields for '{title}'")
        except Exception as e:
            logger.debug(f"Batch op prefetch failed: {e}")

        # Negative-cache anything that wasn't returned (item not found in vault)
        for item_name in uncached:
            if item_name not in found_titles:
                key = self._item_cache_key(item_name)
                if key not in self._cache:
                    self._cache[key] = _NOT_FOUND
                    logger.debug(f"Cached as not-found: '{item_name}'")

    @staticmethod
    def _item_cache_key(item_name: str) -> str:
        """Convert '1Password item title' → CredentialManager cache key.

        Handles both raw item titles ('CData-SharePoint-OAuth') and arbitrary
        strings — falls back to lowercase of the full name.
        """
        parts = item_name.split("-", 2)
        if len(parts) == 3 and parts[0].lower() == "cdata":
            return f"{parts[1]}-{parts[2]}".lower()
        return item_name.lower()

    def get_op_item_template(self, auth_scheme: str, required_props: list[str]) -> dict:
        """
        Generate a 1Password item template JSON for a given auth scheme.
        The user can import this template via `op item create --template`.
        """
        fields = []
        for prop in required_props:
            field_type = "CONCEALED" if any(
                secret in prop.lower()
                for secret in ["secret", "password", "key", "token", "cert"]
            ) else "TEXT"
            fields.append({
                "id": prop.lower().replace(" ", "_"),
                "label": prop,
                "type": field_type,
                "value": ""
            })

        return {
            "title": f"CData-<DriverName>-{auth_scheme}",
            "category": "LOGIN",
            "fields": fields,
            "notes": (
                f"CData JDBC auth scheme credentials for {auth_scheme}.\n"
                "Fill in each field value and rename the title with your driver name."
            )
        }

    def is_op_available(self) -> bool:
        """Check if 1Password CLI is installed and authenticated."""
        try:
            result = subprocess.run(
                [self.op_binary, "account", "list", "--format=json"],
                capture_output=True, text=True, timeout=10
            )
            return result.returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return False

    def list_cdata_items(self) -> list[str]:
        """List all 1Password items that start with 'CData-'."""
        cmd = [self.op_binary, "item", "list", "--format=json"]
        if self.vault:
            cmd += ["--vault", self.vault]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if result.returncode != 0:
            return []
        items = json.loads(result.stdout or "[]")
        return [i["title"] for i in items if i.get("title", "").startswith("CData-")]

    # ------------------------------------------------------------------ #
    # Internal
    # ------------------------------------------------------------------ #

    def _fetch_from_1password(self, item_name: str) -> dict[str, str]:
        cmd = [self.op_binary, "item", "get", item_name, "--format=json"]
        if self.vault:
            cmd += ["--vault", self.vault]
        if self.account:
            cmd += ["--account", self.account]

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        except FileNotFoundError:
            raise CredentialNotFoundError(
                "1Password CLI ('op') not found. Install it or use a credential override file."
            )
        except subprocess.TimeoutExpired:
            raise CredentialNotFoundError("1Password CLI timed out.")

        if result.returncode != 0:
            raise CredentialNotFoundError(
                f"1Password item '{item_name}' not found. "
                f"Create it or add it to your override file.\n"
                f"1Password error: {result.stderr.strip()}"
            )

        try:
            item = json.loads(result.stdout)
        except json.JSONDecodeError as e:
            raise CredentialNotFoundError(f"Failed to parse 1Password response: {e}")

        creds: dict[str, str] = {}
        for field in item.get("fields", []):
            label = field.get("label", "")
            value = field.get("value", "")
            if label and value:
                creds[label] = value

        if not creds:
            raise CredentialNotFoundError(
                f"1Password item '{item_name}' found but has no fields. "
                "Please fill in the credential fields."
            )

        logger.debug(f"Fetched {len(creds)} credential fields for '{item_name}'")
        return creds

    def clear_cache(self):
        self._cache.clear()


def _is_placeholder(value) -> bool:
    v = str(value).strip().lower()
    return (not v or v.startswith("your_") or v.startswith("<") or "example.com" in v
            or v in {"changeme", "password", "xxx", "todo"})
