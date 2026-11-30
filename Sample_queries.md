# Find the violations
The query does the following:
- Get every vertice that has a label `person`
- Follow the outgoing edge `has_account` to the next vertice and names it `a`
- From the account vertice, following incoming edge `session_created_by` back to every session created by the account vertice
- For each session, go to the service that it used and name it `svc`
- Select our not filter, where it finds all vertices that do not contain a valid person session use of a service. If a valid use is found, the vertices are dropped (Not visible)
- The final section, `path()` returns the whole graph, not just the last vertex of `svc`
```
g.V().hasLabel('person').outE('has_account').inV().as('a').
  inE('session_created_by').outV().
  outE('session_used_service').inV().as('svc').
  not(select('a').out('has_role').
  out('grants_permission').out('applies_to').where(eq('svc'))).
  path()
```
---

This query finds all people with access to devices that have 3 or more sessions with different accounts for the same service. This can be used to find devices that may be used to find people that may have gotten malicious access to different accounts for a service.
```
g.V().hasLabel('person').out('uses_device').
  hasLabel('device').as('device').
  in('session_from_device').as('session').
  out('session_created_by').as('account').
  select('session').
  out('session_used_service').as('service').
  where(
    __.in('session_used_service').
       where(
         __.out('session_from_device').
            where(eq('device'))
       ).
       out('session_created_by').
       dedup().
       count().
       is(gte(3))
  ).
  path()
```

# General gremlin queries
All edges between sessions and accounts:
```
g.V().hasLabel("session").
  bothE().
  where(otherV().hasLabel("device"))
```

All `device` vertices and the edges between them:
```
g.V().hasLabel("device")
```