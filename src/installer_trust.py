"""
Trust checks before running a driver installer (security review finding 2).

install_driver may run an installer with administrator rights (UAC), so before running
anything we require:
  * URL downloads: https only, from a CData build host (checked again after redirects).
  * Every installer: a valid Authenticode signature whose signer is CData Software.
  * The file that is checked is a private copy, and that same copy is what runs, so the
    original can't be swapped between the check and the run.

Escape hatch for unsigned internal builds: the USER sets the environment variable
AUTHTESTER_ALLOW_UNSIGNED_INSTALLERS=1 before starting the tester. There is deliberately
no tool parameter for it, so content an agent reads can't switch the check off.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

ALLOW_UNSIGNED_ENV = "AUTHTESTER_ALLOW_UNSIGNED_INSTALLERS"

# Hosts CData builds are served from: the public download site, any *.cdata.com host, and
# the internal nightly build share if one is configured (AUTHTESTER_NIGHTLY_BASE).
from . import settings  # noqa: F401,E402
ALLOWED_HOSTS = {"downloads.cdata.com"}
_nightly_host = urllib.parse.urlparse(os.environ.get("AUTHTESTER_NIGHTLY_BASE", "")).hostname
if _nightly_host:
    ALLOWED_HOSTS.add(_nightly_host.lower())
ALLOWED_DOMAIN_SUFFIXES = (".cdata.com",)

# Signer names seen on real CData installers: "CData Software INC" and "CData Software, Inc."
_TRUSTED_SIGNER = "cdatasoftwareinc"


class UntrustedInstaller(Exception):
    pass


def host_allowed(url: str) -> bool:
    p = urllib.parse.urlparse(url)
    host = (p.hostname or "").lower()
    if p.scheme != "https" or not host:
        return False
    return host in ALLOWED_HOSTS or host == "cdata.com" or host.endswith(ALLOWED_DOMAIN_SUFFIXES)


def download(url: str) -> str:
    """Download an installer from a CData build host into a fresh private folder."""
    if not host_allowed(url):
        raise UntrustedInstaller(
            f"Refusing to download from {urllib.parse.urlparse(url).hostname or url!r}: only https "
            f"URLs on CData build hosts ({', '.join(sorted(ALLOWED_HOSTS))}, *.cdata.com) are allowed.")
    name = Path(urllib.parse.urlparse(url).path).name or "cdata_installer.exe"
    dest = Path(tempfile.mkdtemp(prefix="cdata_inst_")) / name
    with urllib.request.urlopen(url, timeout=600) as resp:
        final = resp.geturl()
        if not host_allowed(final):
            raise UntrustedInstaller(f"Download redirected to a non-CData host ({urllib.parse.urlparse(final).hostname}).")
        with open(dest, "wb") as f:
            shutil.copyfileobj(resp, f)
    return str(dest)


def _normalize(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _subject_field(subject: str, key: str) -> str:
    m = re.search(rf'(?:^|,\s*){key}=("([^"]*)"|[^,]*)', subject or "")
    if not m:
        return ""
    return m.group(2) if m.group(2) is not None else m.group(1).strip()


def signature(path: str) -> dict:
    """Authenticode status and signer of a file (Windows Get-AuthenticodeSignature)."""
    script = ("$s = Get-AuthenticodeSignature -LiteralPath $env:AUTHTESTER_SIGCHECK_PATH; "
              "[pscustomobject]@{status=[string]$s.Status; message=$s.StatusMessage; "
              "subject=$s.SignerCertificate.Subject; thumbprint=$s.SignerCertificate.Thumbprint; "
              "timestamped=[bool]$s.TimeStamperCertificate} | ConvertTo-Json -Compress")
    env = dict(os.environ, AUTHTESTER_SIGCHECK_PATH=str(path))   # path via env: no quoting/injection
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                       capture_output=True, timeout=120, env=env)
    try:
        return json.loads(r.stdout.decode("utf-8", "replace") or "{}")
    except json.JSONDecodeError:
        return {"status": "Unknown", "message": r.stderr.decode("utf-8", "replace")[:300]}


def is_trusted_signature(sig: dict) -> bool:
    subject = sig.get("subject") or ""
    return (sig.get("status") == "Valid"
            and _normalize(_subject_field(subject, "CN")) == _TRUSTED_SIGNER
            and _normalize(_subject_field(subject, "O")) == _TRUSTED_SIGNER)


def verified_copy(path: str) -> tuple[str, dict]:
    """Copy the installer into a fresh private folder, check the copy's signature, and
    return (copy_path, signature_info). Raises UntrustedInstaller if it isn't CData-signed
    (unless the user set AUTHTESTER_ALLOW_UNSIGNED_INSTALLERS=1)."""
    src = Path(path)
    copy = Path(tempfile.mkdtemp(prefix="cdata_inst_")) / src.name
    shutil.copy2(src, copy)
    sig = signature(str(copy))
    info = {"status": sig.get("status"), "signer": _subject_field(sig.get("subject") or "", "CN"),
            "thumbprint": sig.get("thumbprint"), "timestamped": sig.get("timestamped")}
    if is_trusted_signature(sig):
        return str(copy), info
    if os.environ.get(ALLOW_UNSIGNED_ENV) == "1":
        info["warning"] = f"Not CData-signed, allowed because {ALLOW_UNSIGNED_ENV}=1 is set."
        return str(copy), info
    shutil.rmtree(copy.parent, ignore_errors=True)
    raise UntrustedInstaller(
        f"Refusing to run {src.name}: it is not signed by CData Software "
        f"(signature status: {info['status']}, signer: {info['signer'] or 'none'}). "
        f"If this is a trusted internal build, set {ALLOW_UNSIGNED_ENV}=1 yourself and restart the tester.")
