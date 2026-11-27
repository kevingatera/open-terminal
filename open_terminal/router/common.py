"""Identity helpers shared by the router and the gate."""

import hashlib
import hmac
import re

# Open WebUI user ids are UUIDs; allow a conservative superset and nothing that
# could reach a URL, a header or a Docker name unescaped.
USER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
USER_HASH_RE = re.compile(r"^[0-9a-f]{16}$")
USER_KEY_RE = re.compile(r"^[0-9a-f]{64}$")

LABEL_MANAGED = "open-terminal.router.managed"
LABEL_USER = "open-terminal.router.user"
LABEL_TEMPLATE = "open-terminal.router.template"
LABEL_SLOT = "open-terminal.router.slot"


def valid_user_id(user_id: object) -> bool:
    return isinstance(user_id, str) and bool(USER_ID_RE.fullmatch(user_id))


def user_hash(user_id: str) -> str:
    """Stable, non-reversible name component for a user's resources."""
    return hashlib.sha256(user_id.encode()).hexdigest()[:16]


def user_key(secret: str, user_id: str) -> str:
    """The bearer key only that user's container accepts."""
    return hmac.new(secret.encode(), f"open-terminal-user:{user_id}".encode(), hashlib.sha256).hexdigest()


def same_secret(given: object, expected: str) -> bool:
    if not expected or not isinstance(given, str):
        return False
    try:
        return hmac.compare_digest(given.encode(), expected.encode())
    except UnicodeEncodeError:
        return False


def container_name(h: str) -> str:
    return f"ot-u-{h}"


def network_name(h: str) -> str:
    return f"ot-net-{h}"


def volume_name(h: str) -> str:
    return f"ot-home-{h}"


def bridge_name(h: str) -> str:
    # Linux interface names are at most 15 bytes. The host firewall matches "otu+".
    return f"otu{h[:12]}"
