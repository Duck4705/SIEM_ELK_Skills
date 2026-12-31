"""Bounded, read-only aggregations over Security Alerts."""

from .http import failure_info
from .metadata import invalid_response
from .model import Error
from .search import alert_options, compact, search_payload


GROUP_FIELDS = {
    "severity": "kibana.alert.severity",
    "status": "kibana.alert.workflow_status",
    "rule": "kibana.alert.rule.name",
    "host": "host.name",
    "source_ip": "source.ip",
}


def statistics(client, space, args, options):
    if args.alert_schema != "modern":
        raise Error("unsupported_capability", "Alert statistics require the modern Security Alert schema.")
    start, end = (instant.isoformat(timespec="milliseconds") for instant in options[0])
    index, filters, _ = alert_options(args, space)
    filters.insert(0, {"range": {"@timestamp": {
        "gte": start, "lt": end, "format": "strict_date_optional_time"}}})
    groups = list(dict.fromkeys(args.group_by or [*GROUP_FIELDS, "timeline"]))
    interval = "hour" if (options[0][1] - options[0][0]).total_seconds() <= 48 * 3600 else "day"
    aggregations = {
        name: ({"date_histogram": {"field": "@timestamp", "calendar_interval": interval,
                                    "min_doc_count": 1}}
               if name == "timeline" else
               {"terms": {"field": GROUP_FIELDS[name], "size": 10, "order": {"_count": "desc"}}})
        for name in groups
    }
    body = {"query": {"bool": {"filter": filters}}, "size": 0,
            "track_total_hits": True, "aggs": aggregations, "timeout": f"{args.timeout}s"}
    before = client.records()
    payload, adapter, fallback = search_payload(client, space, args, index, body)
    if not isinstance(payload, dict):
        raise invalid_response()
    shards, total, raw_groups = payload.get("_shards"), payload.get("hits"), payload.get("aggregations")
    total = total.get("total") if isinstance(total, dict) else None
    if isinstance(total, int):
        total = {"value": total, "relation": "eq"}
    if (not isinstance(shards, dict) or not isinstance(raw_groups, dict)
            or not isinstance(total, dict) or type(total.get("value")) is not int
            or total["value"] < 0
            or total.get("relation") not in {"eq", "gte"}
            or any(type(shards.get(key)) is not int or shards[key] < 0
                   for key in ("total", "successful", "failed"))):
        raise invalid_response()
    secrets = client.secrets() + [record["value"] for record in before + client.records() if record["value"]]
    results = {}
    other_counts = {}
    for name in groups:
        bucket_set = raw_groups.get(name)
        buckets = bucket_set.get("buckets") if isinstance(bucket_set, dict) else None
        if not isinstance(buckets, list):
            raise invalid_response()
        results[name] = [compact({key: bucket[key] for key in ("key", "key_as_string", "doc_count")
                                  if key in bucket}, secrets)
                         for bucket in buckets[:48] if isinstance(bucket, dict)]
        if name != "timeline":
            other = bucket_set.get("sum_other_doc_count")
            other_counts[name] = other if type(other) is int and other >= 0 else None
    failures = shards.get("failures") or []
    if not isinstance(failures, list):
        raise invalid_response()
    clusters = payload.get("_clusters")
    cluster_partial = isinstance(clusters, dict) and any(
        type(clusters.get(key)) is int and clusters[key] > 0
        for key in ("partial", "failed", "skipped"))
    return {"siem": client.target.id, "space": space, "index": index,
            "adapter": adapter, "start": start, "end": end, "timelineInterval": interval,
            "includeBuildingBlock": args.include_building_block,
            "total": total, "groups": results, "otherBucketCounts": other_counts,
            "isPartial": bool(shards["failed"] or payload.get("timed_out")
                              or payload.get("terminated_early") or cluster_partial),
            "shards": {key: shards[key] for key in ("total", "successful", "failed")},
            "shardFailures": [failure_info(item, secrets) for item in failures[:20] if isinstance(item, dict)],
            **fallback}
