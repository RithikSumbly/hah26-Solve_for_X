# entities

Hosts (event `Computer`) and users (event `User`) derived from stored events. Read only; no ledger kinds. Config (`MITHRIDATE_F_ENTITIES_*`): `HALFLIFEDAYS` (7), `RAREFLEETPCT` (1), `RAREMINFLEET` (3), `RAREMAXHERE` (5).

Routes (all viewer): `GET /v1/entities`, `GET /v1/entities/risk-model`, `GET /v1/entities/:kind/:id`, `GET /v1/entities/:kind/:id/timeline`, `GET /v1/entities/:kind/:id/tree`. `kind` is `host` or `user`; `:id` is the name, URL-encoded, case-insensitive.

## Timeline (stable shape; the cases feature links here)

`GET /v1/entities/:kind/:id/timeline?from&to&types&limit&cursor`

- `from`, `to`: ISO times; default first event of the entity to now. 400 if unparsable or `from > to`.
- `types`: comma list of `event`, `alert`, `hunt_finding`, `response` (default all).
- `limit`: 1-200 (default 100). `cursor`: opaque, pass `next_cursor` back unchanged.
- Order: newest first, by `(ts desc, "<type>:<id>" desc)`; paging is keyset, so no gaps or repeats.

```
{ entity: {kind, name}, from, to, next_cursor: string|null, capped: boolean,
  items: [{ ts, type: "event"|"alert"|"hunt_finding"|"response", id, title,
            host, user, image, command, status, severity, rule_id, ref, count }] }  // unused fields are null
```

`ts` is the event time (events), `first_seen` (alerts), finding time, response creation time. `ref` is the alert id, hunt id or response id. `count` is hit count (alerts) or matched (findings). `capped` is true when the hunt-finding scan stopped at its 1,000-row bound. Alerts for a host match its name; for a user, the alerts whose hits include that user's events.

## Risk (0-100, additive)

See `lib.ts` `FORMULA` (also returned by `/v1/entities/risk-model` and in the route descriptions): open alert priorities (top 3, weights 0.5/0.3/0.2 of 50 points) + criticality (5 per level above 1) + rare processes (4 each, cap 20) + recency decay (negative, half-life 7 days from the latest signal). The `factors` array sums to `score`.

Rare process: image on at most max(1, 1% of the fleet) entities of the kind (fleet at least 3) and fewer than 5 times on this one. Process trees need `ProcessGuid`/`ParentProcessGuid`; without them the tree route answers `mode: "approximate"` with image-to-parent edges.

Limits: alerts, hunts, responses and cases are read from their tables if present (missing feature means empty). Cases are found through the alert queue's `case` history rows. `sort=risk` ranks the 500 most recently seen matches.
