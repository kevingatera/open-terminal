"""Identity helpers shared by the router and the gate."""

import hashlib
import hmac
import re

# Open WebUI user ids are UUIDs; allow a conservative superset and nothing that
# could reach a URL, a header or a Docker name unescaped.
USER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
USER_HASH_RE = re.compile(r"^[0-9a-f]{16}$")

LABEL_MANAGED = "open-terminal.router.managed"
LABEL_USER = "open-terminal.router.user"
LABEL_TEMPLATE = "open-terminal.router.template"

DEFAULT_POOL = "10.231.0.0/16"
EGRESS_ALIAS = "egress"
EGRESS_PORT = 3128
WORKSPACE_PORT = 8000


def valid_user_id(user_id: object) -> bool:
    return isinstance(user_id, str) and bool(USER_ID_RE.fullmatch(user_id))


def user_hash(user_id: str) -> str:
    """Stable, non-reversible name component for a user's resources."""
    return hashlib.sha256(user_id.encode()).hexdigest()[:16]


def _derive(api_key: str, purpose: str) -> str:
    return hmac.new(api_key.encode(), purpose.encode(), hashlib.sha256).hexdigest()


def user_key(api_key: str, h: str) -> str:
    """The bearer key only that user's workspace accepts."""
    return _derive(api_key, f"workspace:{h}")


def gate_token(api_key: str) -> str:
    return _derive(api_key, "gate")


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
