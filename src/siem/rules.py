import json
from uuid import UUID

from .metadata import invalid_response
from .model import invalid
from .search import compact


SUMMARY = ("id", "rule_id", "name", "enabled", "type", "severity", "risk_score")
DETAIL = ("description", "index", "data_view_id", "interval", "from", "to", "language", "tags",
          "timestamp_override", "max_signals", "threat")


def project_rule(payload, names, secrets):
    if not isinstance(payload, dict) or not all(isinstance(payload.get(key), str) and payload[key]
                                                for key in ("id", "rule_id", "name")):
        raise invalid_response()
    return {key: compact(payload[key], secrets) for key in names
            if key in payload and not (isinstance(payload[key], str)
                                       and any(len(secret) >= 8 and secret in payload[key] for secret in secrets))}


def rules(client, space, args):
    context = {"siem": client.target.id, "space": space, "adapter": "detection-engine"}
    secrets = client.secrets()
    if args.command == "list-rules":
        params = {"page": args.page, "per_page": args.limit}
        if args.search is not None:
            if not args.search.strip() or len(args.search) > 255 or not args.search.isprintable():
                raise invalid("Use a printable, nonempty rule search of at most 255 characters.")
            params["filter"] = "alert.attributes.name:" + json.dumps(args.search)
        filters = [params.pop("filter")] if "filter" in params else []
        if args.enabled is not None:
            filters.append("alert.attributes.enabled:" + str(args.enabled).lower())
        if filters:
            params["filter"] = " AND ".join(filters)
        if args.severity:
            # The documented _find filter fields do not include severity. Scan a
            # bounded set of pages, then filter locally and report coverage.
            params["per_page"] = 100
            selected = []
            scanned = 0
            available = None
            for source_page in range(1, 11):
                params["page"] = source_page
                payload = client.call("rules_list", space, query_params=params)
                entries, total = (payload.get("data"), payload.get("total")) if isinstance(payload, dict) else (None, None)
                if not isinstance(entries, list) or type(total) is not int or total < 0:
                    raise invalid_response()
                available = total
                scanned += len(entries)
                selected.extend(rule for rule in entries if isinstance(rule, dict)
                                and rule.get("severity") == args.severity)
                if not entries or scanned >= total:
                    break
            secrets += [cookie["value"] for cookie in client.records() if cookie["value"]]
            begin = (args.page - 1) * args.limit
            complete = scanned >= available
            return {**context, "rules": [project_rule(rule, SUMMARY, secrets)
                                           for rule in selected[begin:begin + args.limit]],
                    "total": len(selected), "totalRelation": "eq" if complete else "gte",
                    "scannedRules": scanned, "coverageRestricted": not complete,
                    "page": args.page, "limit": args.limit,
                    "nextPage": args.page + 1 if begin + args.limit < len(selected) else None}
        payload = client.call("rules_list", space, query_params=params)
        secrets += [cookie["value"] for cookie in client.records() if cookie["value"]]
        entries, total = (payload.get("data"), payload.get("total")) if isinstance(payload, dict) else (None, None)
        if not isinstance(entries, list) or type(total) is not int or total < 0:
            raise invalid_response()
        return {**context, "rules": [project_rule(rule, SUMMARY, secrets) for rule in entries[:args.limit]],
                "total": total, "page": args.page, "limit": args.limit,
                "nextPage": args.page + 1 if args.page * args.limit < total else None}

    if args.id is not None:
        try:
            identifier = str(UUID(args.id))
        except ValueError:
            raise invalid("Use a valid Kibana rule UUID for --id.") from None
        name = "id"
    else:
        name, identifier = "rule_id", args.rule_id
        if not identifier or len(identifier) > 255 or not identifier.isprintable():
            raise invalid("Use a printable rule ID of at most 255 characters.")
    payload = client.call("rule_detail", space, query_params={name: identifier})
    if not isinstance(payload, dict) or payload.get(name) != identifier:
        raise invalid_response()
    secrets += [cookie["value"] for cookie in client.records() if cookie["value"]]
    fields = SUMMARY + DETAIL + (("query",) if args.include_query else ())
    rule = project_rule(payload, fields, secrets)
    if args.include_query and isinstance(payload.get("query"), str):
        query = payload["query"]
        if not any(len(secret) >= 8 and secret in query for secret in secrets):
            rule["query"] = query[:16384]
            rule["queryTruncated"] = len(query) > 16384
    return {**context, "rule": rule}
