import argparse
import http.client
import json
import sys
from contextlib import contextmanager
from types import SimpleNamespace

from .http import Client, protected_routes, verify
from .model import Error, identifier, invalid, parse_target
from .store import Store


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise invalid("Invalid CLI arguments. Run siem <command> --help.")


def bounded(low, high):
    def check(value):
        try:
            number = int(value)
        except ValueError:
            raise argparse.ArgumentTypeError("Expected an integer.") from None
        if not low <= number <= high:
            raise argparse.ArgumentTypeError("Integer out of bounds.")
        return number
    return check


def target_options(parser, *, url=True):
    if url:
        selector = parser.add_mutually_exclusive_group(required=True)
        selector.add_argument("--url")
        selector.add_argument("--siem")
        parser.add_argument("--context", default="default")
        parser.add_argument("--allow-http", action="store_true")
    else:
        parser.add_argument("--siem", required=True)
    parser.add_argument("--space")


def parser():
    root = Parser(prog="siem", allow_abbrev=False,
                  description="Investigate a registered Kibana deployment using approved read-only APIs.")
    commands = root.add_subparsers(dest="command", required=True)

    def add(name, help_text):
        return commands.add_parser(name, help=help_text, allow_abbrev=False)

    register = add("register", "Register a canonical Kibana URL and authentication context.")
    register.add_argument("--url", required=True)
    register.add_argument("--id", required=True)
    register.add_argument("--context", default="default")
    register.add_argument("--allow-http", action="store_true")
    tls = register.add_mutually_exclusive_group()
    tls.add_argument("--skip-tls-verify", dest="skip_tls_verify", action="store_true", default=None)
    tls.add_argument("--verify-tls", dest="skip_tls_verify", action="store_false")
    add("list-siems", "List registered deployments.")
    signin = add("login", "Choose browser sign-in or enter an API key in a local dashboard.")
    target_options(signin)
    signin.add_argument("--method", choices=("choose", "browser", "api-key"), default="choose")
    signin.add_argument("--browser", choices=("msedge", "chrome", "chromium"), default="msedge")
    signin.add_argument("--login-timeout", type=bounded(10, 900), default=180)
    elastic_register = add("elastic-register", "Register an explicit Elasticsearch origin for a SIEM.")
    elastic_register.add_argument("--siem", required=True)
    elastic_register.add_argument("--url", required=True)
    elastic_register.add_argument("--allow-http", action="store_true")
    elastic_register.add_argument("--skip-tls-verify", action="store_true")
    elastic_check = add("elastic-check", "Check the registered Elasticsearch endpoint or the same host on port 9200.")
    elastic_check.add_argument("--siem", required=True)
    elastic_check.add_argument("--index")
    elastic_login = add("elastic-login", "Verify an Elasticsearch API key or Bearer token in a local form.")
    elastic_login.add_argument("--siem", required=True)
    elastic_login.add_argument("--index", required=True)
    elastic_login.add_argument("--method", choices=("reuse-api-key", "api-key", "bearer"), required=True)
    elastic_login.add_argument("--browser", choices=("msedge", "chrome", "chromium"), default="msedge")
    elastic_login.add_argument("--login-timeout", type=bounded(10, 900), default=180)
    add("elastic-logout", "Remove only the direct Elasticsearch credential.").add_argument("--siem", required=True)
    target_options(add("status", "Verify the saved session and report the Kibana version when available."), url=False)
    add("health", "Read Kibana health without using a saved session.").add_argument("--siem", required=True)
    target_options(add("logout", "Remove the selected local session."), url=False)
    check = add("check-query", "Check query APIs, languages and read access without returning documents.")
    target_options(check, url=False)
    selection = check.add_mutually_exclusive_group()
    selection.add_argument("--index")
    selection.add_argument("--data-view-id")
    for name in ("list-spaces", "list-data-views", "list-data-streams"):
        command = add(name, "List metadata in the authorized deployment.")
        target_options(command, url=False)
        command.add_argument("--limit", type=bounded(1, 100), default=50)
        command.add_argument("--offset", type=bounded(0, 10000), default=0)
    listing = add("list-rules", "List detection rules in a Kibana space.")
    target_options(listing, url=False)
    listing.add_argument("--page", type=bounded(1, 10000), default=1)
    listing.add_argument("--limit", type=bounded(1, 100), default=10)
    listing.add_argument("--search", help="Search detection rule names without paging the full inventory.")
    listing.add_argument("--severity", choices=("low", "medium", "high", "critical"))
    enabled = listing.add_mutually_exclusive_group()
    enabled.add_argument("--enabled", dest="enabled", action="store_true", default=None)
    enabled.add_argument("--disabled", dest="enabled", action="store_false")
    detail = add("get-rule", "Read one detection rule by its exact identifier.")
    target_options(detail, url=False)
    rule_id = detail.add_mutually_exclusive_group(required=True)
    rule_id.add_argument("--id", help="Kibana-generated rule UUID.")
    rule_id.add_argument("--rule-id", help="Stable rule ID.")
    detail.add_argument("--include-query", action="store_true")
    for name in ("query", "list-alerts", "alert-stats"):
        cmd = add(name, "Run a bounded search.")
        target_options(cmd)
        cmd.add_argument("--interactive", action="store_true", help="Open one login window if the API requires sign-in.")
        cmd.add_argument("--browser", choices=("msedge", "chrome", "chromium"), default="msedge")
        cmd.add_argument("--login-timeout", type=bounded(10, 900), default=180)
        time_range = cmd.add_mutually_exclusive_group(required=True)
        time_range.add_argument("--last-minutes", type=bounded(1, 44640))
        time_range.add_argument("--start", help="ISO 8601 timestamp with time zone. Requires --end.")
        cmd.add_argument("--end")
        cmd.add_argument("--limit", type=bounded(1, 100), default=10)
        cmd.add_argument("--offset", type=bounded(0, 9900), default=0)
        cmd.add_argument("--timeout", type=bounded(1, 25), default=10)
        cmd.add_argument("--source", action="append", default=[], metavar="FIELD")
        cmd.add_argument("--fields", action="append", default=[], metavar="FIELD")
        cmd.add_argument("--coverage-note", choices=("subset",))
        cmd.add_argument("--backend", choices=("auto", "api", "discover", "elasticsearch") if name == "query"
                         else ("auto", "api", "discover"), default="api",
                         help="REST only, Discover only, or REST first with Discover fallback.")
        if name == "query":
            source = cmd.add_mutually_exclusive_group(required=True)
            source.add_argument("--index")
            source.add_argument("--data-view-id")
            cmd.add_argument("--time-field")
            cmd.add_argument("--language", choices=("kql", "esql", "dsl", "lucene"))
            cmd.add_argument("--intent", choices=("filter", "stats"), default="filter")
            cmd.add_argument("--api", choices=("auto", "console", "agent-builder"), default="auto")
            expression = cmd.add_mutually_exclusive_group()
            expression.add_argument("--dsl-file", help="JSON file or - for stdin. Supported top-level key is query.")
            expression.add_argument("--expression", help="KQL/Lucene filter or ES|QL pipeline after FROM.")
        else:
            cmd.add_argument("--api", choices=("auto", "detection-engine", "console"), default="auto")
            cmd.add_argument("--severity", action="append", choices=("low", "medium", "high", "critical"))
            cmd.add_argument("--workflow-status", action="append", choices=("open", "acknowledged", "closed"))
            cmd.add_argument("--alert-index")
            cmd.add_argument("--alert-id", help="Match the exact Elasticsearch document ID of a Security Alert.")
            cmd.add_argument("--rule-name", help="Match an exact detection rule name.")
            cmd.add_argument("--host-name", help="Match an exact host.name.")
            cmd.add_argument("--include-building-block", action="store_true",
                             help="Include correlation building block alerts.")
            cmd.add_argument("--alert-schema", choices=("modern", "legacy"), default="modern")
            if name == "alert-stats":
                cmd.add_argument("--group-by", action="append",
                                 choices=("severity", "status", "rule", "host", "source_ip", "timeline"))
    return root


@contextmanager
def session(store, target):
    with store.locked(target.lock_key):
        generation, record = store.load(target)
        if not record:
            raise Error("login_required", "No local session is registered for this SIEM. Run login first.")
        api_key = record.get("api_key") if record.get("auth_method") == "api_key" else None
        with Client(target, record.get("cookies", []), api_key=api_key) as client:
            if not client.records() and not api_key:
                raise Error("login_required", "The local session has expired. Run login again.")
            before = client.records()
            try:
                yield client, record
            finally:
                after = client.records()
                if before != after:
                    store.save(target, generation, {**record, "cookies": after})


def browser_login(args, store, target, space):
    from .browser import login
    return login(store, target, space, args.browser, args.login_timeout)


def sign_in(args, store, target, space):
    from .elastic import detect_after_login
    def finish(result):
        return result if getattr(args, "kibana_only", False) else detect_after_login(store, target, result)
    method = getattr(args, "method", "browser")
    if method in {"choose", "api-key"}:
        from .login_ui import select
        method, api_key = select(target, method, args.login_timeout, args.browser)
        if method == "api-key":
            from .api_key import login as api_key_login
            return finish(api_key_login(store, target, space, api_key))
    return finish(browser_login(args, store, target, space))


def execute(args, store):
    command = args.command
    if command == "register":
        target = parse_target(args.url, args.id, args.context, args.allow_http, args.skip_tls_verify is True)
        return store.register(target, update_tls=args.skip_tls_verify is not None).public()
    if command == "list-siems":
        return {"siems": [{**item, "elasticsearch": store.elastic_endpoint(item["id"])}
                          for item in store.list()]}
    if command == "elastic-register":
        from .elastic import endpoint_url
        store.get(identifier(args.siem))
        endpoint = endpoint_url(args.url, allow_http=args.allow_http, skip_tls_verify=args.skip_tls_verify)
        return {"siem": args.siem, **store.register_elastic_endpoint(args.siem, endpoint)}
    if getattr(args, "url", None):
        requested = parse_target(args.url, context=args.context, allow_http=args.allow_http)
        target = store.register(requested, use_existing_id=True)
        default_space = requested.space
    else:
        if getattr(args, "allow_http", False) or getattr(args, "context", "default") != "default":
            raise invalid("Set registration options with --url or register.")
        target = store.get(identifier(args.siem))
        default_space = target.space
    if command == "health":
        from .metadata import health
        with Client(target) as client:
            return health(client)
    requested_space = getattr(args, "space", None)
    space = identifier(requested_space) if requested_space else default_space
    if command in {"elastic-check", "elastic-login", "elastic-logout"}:
        from .elastic import auth_for, default_endpoint, login as elastic_login, logout as elastic_logout, probe
        from .http import validate_index
        endpoint = store.elastic_endpoint(target.id)
        if command == "elastic-logout":
            return elastic_logout(store, target)
        if command == "elastic-check":
            endpoint = endpoint or default_endpoint(target)
            index = validate_index(args.index) if args.index else None
            _, record = store.load(target)
            return {"siem": target.id, **probe(endpoint, auth_for(record, endpoint), index=index)}
        if not endpoint:
            raise Error("unsupported_capability", "Register an Elasticsearch endpoint before saving credentials.")
        secret = None
        if args.method != "reuse-api-key":
            from .login_ui import select
            ui_target = SimpleNamespace(id=target.id, origin=endpoint["origin"])
            _, secret = select(ui_target, "elastic-" + args.method, args.login_timeout, args.browser)
        return elastic_login(store, target, endpoint, args.method, args.index, secret)
    if command == "login":
        return sign_in(args, store, target, space)
    if command == "logout":
        if args.space:
            raise invalid("Logout applies to the whole auth context. Omit --space.")
        return {"siem": target.id, "localSessionRemoved": store.logout(target), "serverRevoked": False}
    if command in {"query", "list-alerts", "alert-stats"}:
        from .search import run_query, search_options, time_bounds
        options = search_options(args)
        if command == "alert-stats":
            from .alert_stats import statistics
            with session(store, target) as (client, _):
                return statistics(client, space, args, options)
        if command == "query" and args.backend == "elasticsearch":
            from .elastic import ElasticClient, auth_for, default_endpoint, query as elastic_query
            endpoint = store.elastic_endpoint(target.id) or default_endpoint(target)
            if not endpoint:
                raise Error("unsupported_capability", "Register an Elasticsearch endpoint before direct search.")
            _, record = store.load(target)
            auth = auth_for(record, endpoint)
            if not auth:
                raise Error("login_required", "Verify an Elasticsearch credential with elastic-login first.")
            with ElasticClient(endpoint, auth) as client:
                return elastic_query(client, target, args, options)
        direct_query = None
        if (command == "query" and args.backend == "auto" and args.api == "auto"
                and args.index and options[2] in {"dsl", "lucene", "esql"}):
            from .elastic import ElasticClient, auth_for, query as elastic_query
            from .elastic import default_endpoint
            endpoint = store.elastic_endpoint(target.id) or default_endpoint(target)
            if endpoint:
                _, direct_record = store.load(target)
                direct_auth = auth_for(direct_record, endpoint)
                if direct_auth:
                    def direct_query():
                        with ElasticClient(endpoint, direct_auth) as direct_client:
                            return elastic_query(direct_client, target, args, options)
        direct_error = None
        if direct_query:
            try:
                return direct_query()
            except Error as exc:
                if exc.code not in {"network_unreachable", "timeout", "tls_error", "login_required",
                                    "permission_denied", "search_target_not_found", "request_rejected",
                                    "unsupported_capability", "partial_results"}:
                    raise
                direct_error = exc.code
        try:
            with session(store, target) as (client, _):
                result = run_query(client, space, args, options)
                return {**result, "elasticsearchFallback": direct_error} if direct_error else result
        except Error as exc:
            if exc.code != "login_required" or not args.interactive:
                raise
        browser_login(args, store, target, space)
        if args.last_minutes:
            options = time_bounds(args), *options[1:]
        with session(store, target) as (client, _):
            return run_query(client, space, args, options)
    from .metadata import metadata
    with session(store, target) as (client, record):
        if command in {"list-rules", "get-rule"}:
            from .rules import rules
            return rules(client, space, args)
        if command in {"check-query", "list-data-streams"}:
            from .capabilities import check_query, list_data_streams
            if command == "list-data-streams":
                return list_data_streams(client, space, args)
            result = check_query(client, space, args)
            if getattr(args, "kibana_only", False):
                return result
            from .elastic import auth_for, default_endpoint, probe
            endpoint = store.elastic_endpoint(target.id) or default_endpoint(target)
            auth = auth_for(record, endpoint)
            if auth:
                try:
                    direct = probe(endpoint, auth, index=result["index"])
                    result["directElasticsearch"] = {
                        "endpoint": endpoint["origin"], "authenticated": True,
                        "indexRead": direct.get("indexRead", "not_checked")}
                    if direct.get("indexRead") == "verified":
                        result["verifiedChoices"]["filter"] = result["verifiedChoices"]["filter"] or "dsl"
                except Error as exc:
                    result["directElasticsearch"] = {"endpoint": endpoint["origin"], "state": exc.code,
                                                    "indexRead": "unverified"}
            else:
                result["directElasticsearch"] = {"endpoint": endpoint["origin"],
                                                "authenticated": False, "indexRead": "not_checked"}
            return result
        if command == "status":
            routes = record["probes"]
            if space != record["space"]:
                with Client(target) as anonymous:
                    routes = protected_routes(anonymous, space)
            route = verify(client, space, routes)
            if getattr(args, "kibana_only", False):
                return {**metadata(client, space, args, route),
                        "authMethod": record.get("auth_method", "browser")}
            from .elastic import auth_for, default_endpoint, probe
            endpoint = store.elastic_endpoint(target.id) or default_endpoint(target)
            auth = auth_for(record, endpoint)
            direct = {"endpoint": endpoint["origin"], "authenticated": False,
                      "indexRead": "not_checked"}
            if auth:
                try:
                    direct.update({key: value for key, value in probe(endpoint, auth).items()
                                   if key in {"authenticated", "version", "reachable"}})
                except Error as exc:
                    direct["state"] = exc.code
            return {**metadata(client, space, args, route),
                    "authMethod": record.get("auth_method", "browser"),
                    "discoverAvailable": bool(client.records()),
                    "elasticsearch": direct}
        return metadata(client, space, args)


def operate(build_args):
    # Suppress raw wire logging even if imported into a host that enabled http.client debugging.
    http.client.HTTPConnection.debuglevel = 0
    try:
        result = execute(build_args(), Store())
        code = "ok"
        if result.get("isPartial"):
            code = "partial_results"
        elif result.get("coverageStatus") == "no_shards":
            code = "no_shards"
        envelope = {"ok": True, "code": code, "data": result}
        json.dumps(envelope, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    except Error as exc:
        envelope = {"ok": False, "code": exc.code, "message": str(exc)}
        if exc.details:
            envelope["details"] = exc.details
    except KeyboardInterrupt:
        envelope = {"ok": False, "code": "cancelled", "message": "The operation was cancelled."}
    except Exception:
        envelope = {"ok": False, "code": "internal_error",
                    "message": "The operation failed locally. Check installation and local storage permissions."}
    return envelope


def main():
    envelope = operate(lambda: parser().parse_args())
    print(json.dumps(envelope, ensure_ascii=True, separators=(",", ":"), allow_nan=False))
    return 0 if envelope["ok"] else 130 if envelope["code"] == "cancelled" else 1


if __name__ == "__main__":
    raise SystemExit(main())
