"""Verify and save a Kibana API key without exposing it through tool results."""

import base64
import binascii

from .http import Client, protected_routes, verify
from .model import Error


def normalize(value):
    if not isinstance(value, str):
        raise Error("invalid_input", "Enter an encoded Kibana API key in the local form.")
    value = value.strip()
    if value.lower().startswith("apikey "):
        value = value[7:].strip()
    if not 8 <= len(value) <= 4096 or any(char.isspace() for char in value):
        raise Error("invalid_input", "Enter one encoded Kibana API key without whitespace.")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise Error("invalid_input", "Enter a valid encoded Kibana API key.") from None
    if b":" not in decoded or not all(decoded.split(b":", 1)):
        raise Error("invalid_input", "Enter an encoded Kibana API key in ID:key format.")
    return value


def login(store, target, space, submitted):
    if target.origin.startswith("http:") and not target.allow_http:
        raise Error("insecure_transport", "Credentialed HTTP requires explicit --allow-http at registration.")
    api_key = normalize(submitted)
    generation, previous = store.load(target)
    with Client(target) as anonymous:
        routes = protected_routes(anonymous, space)
    with Client(target, api_key=api_key) as candidate:
        probe = verify(candidate, space, routes)
    with store.locked(target.lock_key):
        store.save(target, generation, {
            "auth_method": "api_key", "api_key": api_key,
            "cookies": (previous or {}).get("cookies", []),
            "elastic_auth": (previous or {}).get("elastic_auth"),
            "space": space, "probes": routes,
        }, replace=True)
    with Client(target, (previous or {}).get("cookies", [])) as browser_session:
        discover_available = bool(browser_session.records())
    return {"siem": target.id, "space": space, "authenticated": True,
            "authMethod": "api_key", "probe": probe,
            "discoverAvailable": discover_available}
