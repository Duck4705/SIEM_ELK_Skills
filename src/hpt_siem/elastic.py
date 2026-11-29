"""Bounded, read-only access to an explicitly registered Elasticsearch endpoint."""

import os
import re
import time
from urllib.parse import urlsplit

import requests

from .api_key import normalize as normalize_api_key
from .esql import build_esql, format_esql, parse_table
from .http import read_json, validate_index
from .model import Error, invalid
from .search import field, format_result


def endpoint_url(url, *, allow_http=False, skip_tls_verify=False):
    if not isinstance(url, str) or any(ord(char) < 33 or ord(char) > 126 for char in url):
        raise invalid("Use a canonical Elasticsearch HTTP(S) endpoint URL.")
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise invalid("Invalid Elasticsearch endpoint URL.") from None
    if (parts.scheme not in {"http", "https"} or not host or not re.fullmatch(r"[a-z0-9.:-]+", host)
            or parts.username is not None or parts.password is not None or port == 0
            or parts.path not in {"", "/"} or parts.query or parts.fragment):
        raise invalid("Use an Elasticsearch origin without credentials, path or query string.")
    if parts.scheme == "http" and not allow_http:
        raise Error("insecure_transport", "Explicitly allow HTTP before sending Elasticsearch credentials.")
    if parts.scheme != "https" and skip_tls_verify:
        raise invalid("TLS verification can only be skipped for HTTPS endpoints.")
    host = f"[{host}]" if ":" in host else host
    origin = f"{parts.scheme}://{host}"
    if port and port != (80 if parts.scheme == "http" else 443):
        origin += f":{port}"
    return {"origin": origin, "allow_http": bool(allow_http),
            "skip_tls_verify": bool(skip_tls_verify)}


def default_endpoint(target):
    parts = urlsplit(target.origin)
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    return {"origin": f"{parts.scheme}://{host}:9200", "allow_http": target.allow_http,
            "skip_tls_verify": target.skip_tls_verify, "registered": False}


def detect_after_login(store, target, login_result):
    """Best-effort same-host discovery; never make a successful Kibana login fail."""
    endpoint = store.elastic_endpoint(target.id) or default_endpoint(target)
    summary = {"endpoint": endpoint["origin"], "authenticated": False,
               "indexRead": "not_checked"}
    try:
        _, record = store.load(target)
        auth = ("ApiKey", record["api_key"]) if (record or {}).get("auth_method") == "api_key" else None
        observed = probe(endpoint, auth)
        summary.update({key: observed[key] for key in ("reachable", "authRequired", "version", "authenticated")
                        if key in observed})
        if auth and observed.get("authenticated"):
            if not endpoint.get("registered", True):
                store.register_elastic_endpoint(target.id, endpoint)
            with store.locked(target.lock_key):
                generation, latest = store.load(target)
                if latest and latest.get("auth_method") == "api_key" and latest.get("api_key") == auth[1]:
                    store.save(target, generation, {**latest, "elastic_auth": {
                        "origin": endpoint["origin"], "scheme": "ApiKey", "source": "kibana_api_key"
                    }}, replace=True)
            summary["authenticated"] = True
    except Error as exc:
        summary["state"] = exc.code
    return {**login_result, "elasticsearch": summary}


def auth_for(record, endpoint):
    auth = (record or {}).get("elastic_auth")
    if not isinstance(auth, dict) or auth.get("origin") != endpoint["origin"]:
        return None
    secret = (record or {}).get("api_key") if auth.get("source") == "kibana_api_key" else auth.get("secret")
    if not isinstance(secret, str) or not secret:
        return None
    if auth.get("scheme") not in {"ApiKey", "Bearer"}:
        return None
    return auth["scheme"], secret


class ElasticClient:
    def __init__(self, endpoint, auth=None):
        self.endpoint = endpoint
        self.auth = auth
        self.adapter = requests.adapters.HTTPAdapter()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.adapter.close()

    def request(self, method, path, *, body=None, timeout=8):
        allowed = (method, path.split("?", 1)[0]) in {("GET", "/"), ("POST", "/_query")}
        if method == "POST" and path.endswith("/_search") and path.count("/") == 2:
            validate_index(path[1:-8])
            allowed = True
        if not allowed:
            raise invalid("The Elasticsearch route is outside the read-only allowlist.")
        url = self.endpoint["origin"] + path
        headers = {"Accept": "application/json"}
        if self.auth:
            if urlsplit(url).scheme != "https" and not self.endpoint["allow_http"]:
                raise Error("insecure_transport", "Elasticsearch credentials require approved HTTP or TLS.")
            headers["Authorization"] = self.auth[0] + " " + self.auth[1]
        prepared = requests.Request(method, url, json=body, headers=headers).prepare()
        if prepared.url != url:
            raise invalid("The Elasticsearch URL changed during request preparation.")
        try:
            with self.adapter.send(prepared, stream=True, timeout=(min(timeout, 5), timeout),
                                   proxies={}, verify=False if self.endpoint["skip_tls_verify"] else (
                                       os.environ.get("HPT_SIEM_CA_BUNDLE") or True)) as response:
                if 300 <= response.status_code < 400:
                    raise Error("redirect_blocked", "Elasticsearch returned a redirect; credentials were not forwarded.")
                payload = read_json(response, time.monotonic() + timeout)
                return response.status_code, payload, response.headers.get("X-Elastic-Product")
        except requests.exceptions.SSLError:
            raise Error("tls_error", "Elasticsearch TLS verification failed.") from None
        except requests.exceptions.Timeout:
            raise Error("timeout", "Elasticsearch did not respond in time.") from None
        except (requests.exceptions.RequestException, OSError):
            raise Error("network_unreachable", "Could not reach the registered Elasticsearch endpoint.") from None
        except (ValueError, UnicodeError, RecursionError):
            raise Error("invalid_response", "Elasticsearch returned invalid JSON.") from None

    def checked(self, method, path, *, body=None, timeout=8):
        status, payload, _ = self.request(method, path, body=body, timeout=timeout)
        if status != 200:
            code = {400: "request_rejected", 401: "login_required", 403: "permission_denied",
                    404: "search_target_not_found", 408: "timeout", 429: "rate_limited"}.get(status, "upstream_error")
            raise Error(code, "Elasticsearch rejected the approved read-only request.",
                        {"layer": "elasticsearch", "httpStatus": status})
        return payload

    def search(self, index, body, timeout=8):
        return self.checked("POST", "/" + validate_index(index) + "/_search", body=body, timeout=timeout)

    def esql(self, body, timeout=8):
        return self.checked("POST", "/_query?format=json", body=body, timeout=timeout)


def probe(endpoint, auth=None, *, index=None):
    with ElasticClient(endpoint) as anonymous:
        status, payload, product = anonymous.request("GET", "/")
    error = payload.get("error") if isinstance(payload, dict) else None
    elastic = product == "Elasticsearch" or (status == 401 and isinstance(error, dict)
                                               and error.get("type") == "security_exception")
    if not elastic and status == 200 and isinstance(payload, dict):
        elastic = isinstance(payload.get("version"), dict) and isinstance(payload.get("cluster_name"), str)
    if not elastic:
        raise Error("unsupported_capability", "Port responded but did not identify as Elasticsearch.",
                    {"httpStatus": status})
    result = {"endpoint": endpoint["origin"], "reachable": True, "elasticsearch": True,
              "httpStatus": status, "authRequired": status == 401,
              "registered": endpoint.get("registered", True)}
    if auth:
        with ElasticClient(endpoint, auth) as client:
            identity = client.checked("GET", "/")
            result["authenticated"] = True
            result["version"] = (identity.get("version") or {}).get("number")
            result["authMethod"] = "api_key" if auth[0] == "ApiKey" else "bearer"
            if index:
                payload = client.search(index, {"query": {"match_none": {}}, "size": 0,
                                                "_source": False, "track_total_hits": False})
                shards = payload.get("_shards") if isinstance(payload, dict) else None
                if (not isinstance(shards, dict) or type(shards.get("successful")) is not int
                        or type(shards.get("failed")) is not int or shards["failed"]
                        or not shards["successful"] or payload.get("timed_out")):
                    raise Error("partial_results", "Elasticsearch index read could not be verified completely.")
                result["index"] = index
                result["indexRead"] = "verified"
                result["shards"] = {name: shards[name] for name in ("total", "successful", "failed")}
    elif index:
        result["index"] = index
        result["indexRead"] = "unverified"
    return result


def login(store, target, endpoint, method, index, secret=None):
    index = validate_index(index)
    generation, previous = store.load(target)
    if method == "reuse-api-key":
        value = (previous or {}).get("api_key")
        if not value:
            raise Error("login_required", "Log in to Kibana with an API key or enter a separate Elasticsearch credential.")
        auth = ("ApiKey", value)
        saved = {"origin": endpoint["origin"], "scheme": "ApiKey", "source": "kibana_api_key"}
    elif method == "api-key":
        auth = ("ApiKey", normalize_api_key(secret))
        saved = {"origin": endpoint["origin"], "scheme": "ApiKey", "source": "stored", "secret": auth[1]}
    elif method == "bearer":
        if (not isinstance(secret, str) or not 8 <= len(secret) <= 4096
                or any(char.isspace() or not char.isprintable() for char in secret)):
            raise invalid("Enter one Bearer token in the local form without whitespace.")
        auth = ("Bearer", secret)
        saved = {"origin": endpoint["origin"], "scheme": "Bearer", "source": "stored", "secret": secret}
    else:
        raise invalid("Choose reuse-api-key, api-key or bearer.")
    verified = probe(endpoint, auth, index=index)
    with store.locked(target.lock_key):
        store.save(target, generation, {**(previous or {}), "elastic_auth": saved}, replace=True)
    return {"siem": target.id, **verified}


def logout(store, target):
    with store.locked(target.lock_key):
        generation, record = store.load(target)
        if not record or not record.get("elastic_auth"):
            return {"siem": target.id, "localElasticsearchCredentialRemoved": False}
        store.save(target, generation, {**record, "elastic_auth": None}, replace=True)
    return {"siem": target.id, "localElasticsearchCredentialRemoved": True}


def query(client, target, args, options):
    if args.data_view_id:
        raise invalid("Direct Elasticsearch searches require an index; data views belong to Kibana.")
    if args.api != "auto":
        raise invalid("Direct Elasticsearch searches do not use Kibana API adapters.")
    index = validate_index(args.index)
    bounds, expression, language = options
    if language == "kql":
        raise Error("unsupported_language", "Direct Elasticsearch does not accept KQL. Use Search DSL, Lucene or ES|QL.")
    timestamp = field(args.time_field or "@timestamp")
    start, end = (date.isoformat(timespec="milliseconds") for date in bounds)
    context = {"siem": target.id, "space": args.space or target.space, "index": index,
               "elasticsearchOrigin": client.endpoint["origin"], "adapter": "elasticsearch",
               "language": language, "timeField": timestamp, "start": start, "end": end,
               "coverageRestricted": args.coverage_note == "subset"}
    secrets = [client.auth[1]]
    if language == "esql":
        statement, fields, _, _ = build_esql(args, options, index, timestamp)
        columns, rows, partial = parse_table(client.esql({"query": statement}, args.timeout), "elasticsearch")
        return format_esql(columns, rows, partial, fields, secrets, args.limit, context)
    query_clause = expression or {"match_all": {}}
    fields, source = args.fields, args.source or False
    body = {"query": {"bool": {"filter": [
        {"range": {timestamp: {"gte": start, "lt": end, "format": "strict_date_optional_time"}}},
        query_clause]}}, "from": args.offset, "size": args.limit, "timeout": f"{args.timeout}s",
        "sort": [{timestamp: {"order": "desc", "unmapped_type": "date"}}],
        "track_total_hits": 10000, "_source": source}
    if fields:
        body["fields"] = fields
    payload = client.search(index, body, args.timeout + 4)
    return {**context, **format_result(payload, args, [{"value": secret} for secret in secrets], source, fields)}
