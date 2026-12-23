"""
1Password → driver property mapping.

Items often hold several credential sets in sections (e.g. Workday: top-level
Basic user, "Driver OAuth Configuration", "ISU AuthScheme", "Secondary Users").
Mapping is therefore scoped to ONE section per scheme:

  - op_sections[scheme] names the section ("(none)" = fields outside any section), or
  - exactly one section whose name contains the scheme name is picked automatically, or
  - otherwise all fields are considered, restricted to the scheme's known credential props.

A property with two different candidate values is reported as ambiguous and the
scheme is not run — values are never picked silently. Connection-routing
properties (BaseURL, CallbackURL, ...) missing from the chosen section are filled
from the rest of the item when the item has exactly one value for them.

Field values never leave this module except as connection properties: callers
get labels and sections for reporting.
"""
from __future__ import annotations
import json
import re
import subprocess
import threading
from dataclasses import dataclass, field

from .test_generator import is_address, is_structural

OP_ACCOUNT = "cdatasoftware.1password.com"
OP_PROMPT_TIMEOUT_S = 120
NO_SECTION = "(none)"

# Only unambiguous synonyms: generic words like "secret", "token" or "key" are
# deliberately absent because they matched the wrong property in practice.
PROP_ALIASES: dict[str, list[str]] = {
    "User":              ["user", "username", "login", "email", "userid", "loginid"],
    "Password":          ["password", "pass", "passwd", "credential", "userpassword"],
    "OAuthClientId":     ["clientid", "appid", "applicationid", "consumerkey", "oauthclientid"],
    "OAuthClientSecret": ["clientsecret", "appsecret", "applicationsecret", "consumersecret"],
    "OAuthRefreshToken": ["refreshtoken"],
    "OAuthAccessToken":  ["accesstoken"],
    "AzureTenant":       ["tenantid", "directoryid", "azuretenant"],
    "UserToken":         ["usertoken"],
    "ApplicationToken":  ["applicationtoken", "apptoken"],
    "APIKey":            ["apikey"],
    "APIToken":          ["apitoken"],
    "CertificatePassword": ["certificatepassword", "certpassword"],
    "PrivateKey":        ["privatekey"],
    "CallbackURL":       ["callbackurl", "redirecturi", "redirecturl"],
    "Server":            ["server", "host", "hostname", "servername", "serveraddress"],
    "Port":              ["port"],
    "Database":          ["database", "dbname", "databasename"],
    "AccountId":         ["accountid", "acountid"],
    "Account":           ["account", "accountname", "accountid", "acountid"],
    "URL":               ["url", "driverurl", "instanceurl", "siteurl", "serverurl"],
    "OAuthAccessTokenSecret": ["accesstokensecret", "oauthaccesstokensecret", "tokensecret"],
    "OAuthJWTIssuer":    ["jwtissuer", "clientemail", "serviceaccountemail"],
}
# Address props (test_generator.is_address) are taken from anywhere in the item when it
# has exactly one value for them, and never mutated.
# Driver props that take the item's website, most specific first.
_URL_PROPS = ["URL", "Url", "InstanceURL", "SiteURL", "ServerURL", "Endpoint", "Server"]
COMMON_PROPS = list(PROP_ALIASES)

_IGNORED_LABELS = {
    "notesplain", "notes", "lastupdated", "secretlastupdated", "secretlastupated",
    "authscheme", "initiateoauth", "oauthsettingslocation", "logfile", "verbosity",
}
_IGNORED_CONN_PROPS = {"authscheme", "initiateoauth", "oauthsettingslocation", "logfile",
                       "verbosity", "logmodules", "other"}

_op_cache: dict[str, list["OpField"]] = {}
_ITEM_ID = re.compile(r"^[a-z0-9]{26}$")
# One op call at a time: parallel calls each raise their own approval prompt.
_op_lock = threading.RLock()


@dataclass
class OpField:
    item: str
    section: str          # "" = not in a section
    label: str
    value: str
    type: str = ""
    from_notes: bool = False   # a "key: value" line of the item's notes, not a real field

    @property
    def source(self) -> str:
        notes = "notes › " if self.from_notes else ""
        return f"{self.item} › {self.section or NO_SECTION} › {notes}{self.label}"


@dataclass
class SchemeMapping:
    creds: dict[str, str] = field(default_factory=dict)
    sources: dict[str, str] = field(default_factory=dict)       # prop → where it came from
    ambiguous: dict[str, list[str]] = field(default_factory=dict)
    scope: str = ""
    error: str | None = None


def norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


# ------------------------------------------------------------------ #
# Fetching
# ------------------------------------------------------------------ #

def fetch_items(item_names: list[str]) -> dict[str, list[OpField]]:
    with _op_lock:
        return _fetch_items(item_names)


def _fetch_items(item_names: list[str]) -> dict[str, list[OpField]]:
    """Fetch items in one `op` call; cached for the life of this process.

    1Password approves `op` per calling process, so keeping everything in one
    long-lived process (the MCP server) means one approval per session.
    """
    uncached = [n for n in item_names if n not in _op_cache]
    if uncached:
        # `op item get` takes one item per argument list; several go through stdin as
        # [{"id": ...}] (titles are resolved to ids first).
        target, stdin = [uncached[0]], None
        if len(uncached) > 1:
            by_title: dict[str, str] = {}
            for it in list_items():
                by_title.setdefault(it["title"].lower(), it["id"])
            ids = [n if _ITEM_ID.match(n) else by_title.get(n.lower(), n) for n in uncached]
            target, stdin = ["-"], json.dumps([{"id": i} for i in dict.fromkeys(ids)]).encode()
        try:
            proc = subprocess.run(
                ["op", "item", "get", *target, "--format=json", "--reveal", "--account", OP_ACCOUNT],
                input=stdin, capture_output=True, timeout=OP_PROMPT_TIMEOUT_S,
            )
        except FileNotFoundError:
            raise RuntimeError("1Password CLI ('op') is not installed or not on PATH.")
        except subprocess.TimeoutExpired:
            raise RuntimeError(
                f"1Password did not respond within {OP_PROMPT_TIMEOUT_S}s. Approve the 1Password "
                "authorization prompt (it may be behind other windows) and retry."
            )
        stdout = proc.stdout.decode("utf-8-sig", errors="replace").strip()
        stderr = proc.stderr.decode("utf-8-sig", errors="replace").strip()
        items = _parse_json_stream(stdout)
        if not items:
            hint = ""
            if "prompt dismissed" in stderr or "not signed in" in stderr:
                hint = (" — the 1Password authorization prompt was missed or dismissed. "
                        "It may be behind other windows; retry and approve it.")
            raise RuntimeError((stderr[:300] or "1Password returned no output") + hint)
        for item in items:
            fields = [_to_field(item.get("title", ""), f) for f in item.get("fields", [])]
            # Login items keep their address in "urls", not in fields.
            urls = sorted(item.get("urls") or [], key=lambda u: not u.get("primary"))
            if urls and urls[0].get("href"):
                fields.append(OpField(item=item.get("title", ""), section="", label="website",
                                      value=str(urls[0]["href"]), type="URL"))
            fields = [f for f in fields if f.label and f.value]
            fields += notes_fields(fields)
            for key in {item.get("title", ""), item.get("id", "")}:
                if key:
                    _op_cache[key] = fields
        # op matches titles case-insensitively; key the cache by the name as requested too.
        by_lower = {str(i.get("title", "")).lower(): i.get("title", "") for i in items}
        for n in uncached:
            if n not in _op_cache and n.lower() in by_lower:
                _op_cache[n] = _op_cache[by_lower[n.lower()]]
        if len(uncached) == 1 and len(items) == 1 and uncached[0] not in _op_cache:
            _op_cache[uncached[0]] = _op_cache[items[0].get("title") or items[0].get("id")]
        missing = [n for n in uncached if n not in _op_cache]
        if missing:
            raise RuntimeError(f"1Password items not found: {missing}. {stderr[:200]}")
    return {n: _op_cache[n] for n in item_names}


def describe_items(items: dict[str, list[OpField]]) -> dict:
    """Sections and field labels per item — no values."""
    out: dict[str, dict[str, list[str]]] = {}
    for name, fields in items.items():
        sections: dict[str, list[str]] = {}
        for f in fields:
            label = f"notes › {f.label}" if f.from_notes else f.label
            sections.setdefault(f.section or NO_SECTION, []).append(label)
        out[name] = sections
    return out


_NOTES_LABELS = {"notesplain", "notes"}
_NOTE_LINE = re.compile(r"^\s*(?:[-*•>#]+\s*)*(?P<key>[^:=]{1,40}?)\s*[:=]\s*(?P<value>.+?)\s*$")
_JDBC_PREFIX = re.compile(r"^\s*jdbc:[a-z0-9]+:", re.I)


def parse_notes(text: str) -> list[tuple[str, str]]:
    """`Key: value` / `Key = value` lines of a notes field → [(key, value)].

    A line holding a connection string (`User=a;Password=b`, optionally `jdbc:x:`-prefixed)
    comes back as ("connection string", line) so the normal connection-string parsing
    handles it. Free text, URLs and over-long keys are skipped.
    """
    out: list[tuple[str, str]] = []
    for raw in text.splitlines():
        line = raw.strip().strip("*_`").strip()
        if not line:
            continue
        body = _JDBC_PREFIX.sub("", line)
        if ";" in body and body.count("=") >= 2:
            out.append(("connection string", body))
            continue
        m = _NOTE_LINE.match(line)
        if not m:
            continue
        key = m.group("key").strip().strip("*_`").strip()
        value = m.group("value").strip().strip("`").strip()
        if (not key or not value or value.startswith("//") or len(key.split()) > 4
                or not re.search(r"[A-Za-z]", key)):
            continue
        out.append((key, value))
    return out


def notes_fields(fields: list[OpField]) -> list[OpField]:
    """Extra fields for the `key: value` lines of an item's notes."""
    out = []
    for f in fields:
        if norm(f.label) in _NOTES_LABELS and not f.from_notes:
            out += [OpField(item=f.item, section=f.section, label=k, value=v, from_notes=True)
                    for k, v in parse_notes(f.value)]
    return out


def _to_field(item_title: str, f: dict) -> OpField:
    section = (f.get("section") or {}).get("label") or ""
    value = f.get("value")
    return OpField(item=item_title, section=section, label=f.get("label") or "",
                   value="" if value is None else str(value), type=f.get("type") or "")


def _parse_json_stream(text: str) -> list[dict]:
    """`op item get A B` prints one JSON object per item, back to back (not an array)."""
    dec = json.JSONDecoder()
    out, i = [], 0
    while i < len(text):
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            break
        obj, i = dec.raw_decode(text, i)
        out.extend(obj if isinstance(obj, list) else [obj])
    return out


def parse_connection_string(s: str) -> dict[str, str]:
    """Parse `Key=Value;Key2='quoted;value'` into a dict."""
    out: dict[str, str] = {}
    i, n = 0, len(s)
    while i < n:
        j = s.find("=", i)
        if j < 0:
            break
        key = s[i:j].strip().strip(";").strip()
        i = j + 1
        while i < n and s[i] == " ":
            i += 1
        if i < n and s[i] in "'\"":
            q = s[i]
            i += 1
            val = []
            while i < n:
                if s[i] == q and i + 1 < n and s[i + 1] == q:
                    val.append(q)
                    i += 2
                elif s[i] == q:
                    i += 1
                    break
                else:
                    val.append(s[i])
                    i += 1
            value = "".join(val)
            k = s.find(";", i)
            i = n if k < 0 else k + 1
        else:
            k = s.find(";", i)
            value = s[i:] if k < 0 else s[i:k]
            i = n if k < 0 else k + 1
        if key:
            out[key] = value.strip()
    return out


# ------------------------------------------------------------------ #
# Mapping
# ------------------------------------------------------------------ #

def map_for_scheme(
    fields: list[OpField],
    scheme: str,
    section: str | None,
    driver_props: list[str],
    scheme_props: list[str] | None,
) -> SchemeMapping:
    """
    driver_props: every property name the driver exposes.
    scheme_props: the scheme's known credential props (driver override / bundled
                  config), or None when unknown.
    """
    res = SchemeMapping()
    sections = sorted({f.section for f in fields if f.section})

    if section is not None:
        chosen = _resolve_section(section, sections)
        if chosen is None:
            res.error = (f"1Password section '{section}' not found or ambiguous for {scheme}. "
                         f"Sections: {[NO_SECTION] + sections}")
            return res
        scoped = [f for f in fields if f.section == chosen]
        res.scope = chosen or NO_SECTION
    else:
        auto = [s for s in sections if norm(scheme) in norm(s)]
        if len(auto) == 1:
            scoped = [f for f in fields if f.section == auto[0]]
            res.scope = f"{auto[0]} (auto)"
        else:
            scoped = None
            res.scope = "whole item"

    known = {p.lower() for p in driver_props}
    common = [p for p in COMMON_PROPS if not known or p.lower() in known]
    if scoped is not None:
        wanted = _unique(driver_props + common + (scheme_props or []))
        candidates = _match(scoped, wanted)
    else:
        if not scheme_props:
            res.error = (f"No section matches '{scheme}' and its credential properties are unknown. "
                         f"Pass op_sections to choose one of: {[NO_SECTION] + sections}")
            return res
        routing = [p for p in driver_props if is_structural(p) or is_address(p)]
        candidates = _match(fields, _unique(scheme_props + routing))

    # A credential the scheme needs that lives in another section (e.g. Sage Intacct's
    # Sender ID): take it only when the whole item has exactly one value for it.
    if scoped is not None and scheme_props:
        for prop, cands in _match(fields, list(scheme_props)).items():
            if prop not in candidates and len({c[0] for c in cands}) == 1:
                candidates[prop] = cands

    # Routing props (BaseURL, CallbackURL...) absent from the section: take them
    # from anywhere in the item if the item agrees on a single value.
    routing_wanted = [p for p in _unique(driver_props + common) if is_structural(p) or is_address(p)]
    for prop, cands in _match(fields, routing_wanted).items():
        if prop not in candidates and len({c[0] for c in cands}) == 1:
            candidates[prop] = cands

    for prop, cands in candidates.items():
        best = min(c[2] for c in cands)
        top = [c for c in cands if c[2] == best]
        values = {c[0] for c in top}
        if len(values) > 1:
            # A section named for the driver ("Driver Configuration") beats website-login fields.
            sec = lambda c: c[1].split(" › ")[1]
            drv = [c for c in top if "driver" in sec(c).lower()]
            others = [c for c in top if c not in drv]
            if (drv and len({c[0] for c in drv}) == 1
                    and all(sec(c) == NO_SECTION for c in others)):
                top, values = drv, {drv[0][0]}
        if len(values) == 1:
            res.creds[prop] = top[0][0]
            res.sources[prop] = top[0][1]
        else:
            res.ambiguous[prop] = [c[1] for c in top]

    # No address mapped at all: use the item's website for the driver's URL-type prop.
    has_address = any(
        (norm(p).endswith(("url", "uri")) or norm(p) in ("server", "host", "endpoint"))
        and not any(w in norm(p) for w in ("callback", "redirect", "oauth", "sso", "login", "token"))
        for p in res.creds)
    sites = {f.value for f in fields if norm(f.label) == "website"}
    if not has_address and len(sites) == 1:
        target = next((p for p in _URL_PROPS if p.lower() in known), None)
        if target and target not in res.ambiguous:
            site = sites.pop()
            src = f"{fields[0].item} › website"
            if norm(target) in ("server", "host"):
                hostport = re.sub(r"^[a-z]+://", "", site).split("/")[0]
                site, _, port = hostport.partition(":")
                if port.isdigit() and "port" in known and "Port" not in res.creds:
                    res.creds["Port"] = port
                    res.sources["Port"] = src
            res.creds[target] = site
            res.sources[target] = src
    return res


def _resolve_section(wanted: str, sections: list[str]) -> str | None:
    if norm(wanted) in ("", "none", "nosection"):
        return ""
    exact = [s for s in sections if s.lower() == wanted.lower()]
    if len(exact) == 1:
        return exact[0]
    partial = [s for s in sections if norm(wanted) in norm(s)]
    return partial[0] if len(partial) == 1 else None


def _match(fields: list[OpField], wanted: list[str]) -> dict[str, list[tuple[str, str, int]]]:
    """prop → [(value, source, priority)]; priority 0 = own field, 1 = from a connection string."""
    by_norm = {norm(p): p for p in wanted}
    aliases = {norm(a): p for p in wanted for a in PROP_ALIASES.get(p, [])}
    tokens = sorted(
        [(norm(p), p) for p in wanted if len(norm(p)) >= 4]
        + [(norm(a), p) for p in wanted for a in PROP_ALIASES.get(p, []) if len(norm(a)) >= 4],
        key=lambda t: -len(t[0]),
    )
    out: dict[str, list[tuple[str, str, int]]] = {}

    for f in fields:
        lab = norm(f.label)
        if not lab or lab in _IGNORED_LABELS:
            continue
        if lab == "connectionstring":
            for k, v in parse_connection_string(f.value).items():
                prop = by_norm.get(norm(k))
                if prop and v and norm(k) not in _IGNORED_CONN_PROPS:
                    out.setdefault(prop, []).append((v, f"{f.source} [{k}]", 1))
            continue
        prop = by_norm.get(lab) or aliases.get(lab)
        if prop is None:
            hits = [(t, p) for t, p in tokens if t in lab]
            if hits:
                longest = len(hits[0][0])
                props = {p for t, p in hits if len(t) == longest}
                prop = props.pop() if len(props) == 1 else None
        if prop:
            out.setdefault(prop, []).append((f.value, f.source, 0))
    return out


def _unique(xs: list[str]) -> list[str]:
    seen, out = set(), []
    for x in xs:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


# ------------------------------------------------------------------ #
# Item discovery (titles only — no field values)
# ------------------------------------------------------------------ #

_item_list_cache: list[dict] | None = None


def list_items() -> list[dict]:
    """All items visible to this account: [{"id", "title", "category", "vault"}].
    One `op` call per process, cached; no field values are read."""
    with _op_lock:
        return _list_items()


def _list_items() -> list[dict]:
    global _item_list_cache
    if _item_list_cache is not None:
        return _item_list_cache
    try:
        proc = subprocess.run(
            ["op", "item", "list", "--format=json", "--account", OP_ACCOUNT],
            capture_output=True, timeout=OP_PROMPT_TIMEOUT_S,
        )
    except FileNotFoundError:
        raise RuntimeError("1Password CLI ('op') is not installed or not on PATH.")
    except subprocess.TimeoutExpired:
        raise RuntimeError(
            f"1Password did not respond within {OP_PROMPT_TIMEOUT_S}s. Approve the 1Password "
            "authorization prompt (it may be behind other windows) and retry."
        )
    stdout = proc.stdout.decode("utf-8-sig", errors="replace").strip()
    if not stdout:
        stderr = proc.stderr.decode("utf-8-sig", errors="replace").strip()
        raise RuntimeError(stderr[:300] or "1Password returned no output")
    raw = json.loads(stdout)
    _item_list_cache = [
        {"id": i.get("id", ""), "title": i.get("title", ""), "category": i.get("category", ""),
         "vault": (i.get("vault") or {}).get("name", "")}
        for i in raw
    ]
    return _item_list_cache


# Words that say nothing about which product an item is for.
_STOP = {"cdata", "test", "testing", "instance", "account", "jdbc", "driver", "drivers", "api",
         "the", "and", "for", "dev", "prod", "sandbox", "login", "user", "admin", "cloud",
         "online", "server", "connect", "sync", "old", "new", "qa", "service", "app"}


def match_items(products: list[str], items: list[dict] | None = None) -> dict[str, list[dict]]:
    """Map each product name to the 1Password items whose title names it.

    Matching is on whole normalised words (or the whole normalised product name as a
    title prefix), so "Box" does not match "Dropbox" and "SQL" does not match everything.
    """
    items = items if items is not None else list_items()
    best: dict[int, tuple[int, str]] = {}            # item index -> (match length, product)
    for product in products:
        p = norm(product)
        if len(p) < 3:
            continue
        for idx, it in enumerate(items):
            words = [norm(w) for w in re.split(r"[^A-Za-z0-9]+", it["title"]) if w]
            runs = {"".join(words[i:j]) for i in range(len(words))
                    for j in range(i + 1, min(len(words), i + 5) + 1)}
            joined = "".join(words)
            if p in runs or (joined.startswith(p) and len(p) >= 5):
                # An item belongs to the most specific product it names:
                # "SSAS (SQL Server Analysis Services)" → SQL Server Analysis Services, not SQL Server.
                if idx not in best or len(p) > best[idx][0]:
                    best[idx] = (len(p), product)
    out: dict[str, list[dict]] = {}
    for idx, (_, product) in sorted(best.items()):
        out.setdefault(product, []).append(items[idx])
    return out
