"""Functional and security checks of a recovered database.

    .venv/bin/python backup/verify_restore.py --port 18090 --secrets FILE

FILE has the format of .env and holds the values that were valid at backup time:
HUGEGRAPH_ADMIN_PASSWORD, PII_ENCRYPTION_KEY and the passwords of the configured
users. The expected schema and access rules come from json/ in this repository.
The only write request is one that must be refused.

Coverage: schema elements are compared by name only; access rules by names,
resource types and labels (not property filters); indexes by one sample each;
safe words by their stored format (the words are not needed). The files of a
recovery are compared completely by restore.py.

Exit code 0: all checks ran and none failed. 1: a check failed, do not use the
database. 5: no failure, but at least one check could not run.
"""
import argparse
import json
import re
import sys
from pathlib import Path

import requests
from cryptography.fernet import Fernet, InvalidToken

import common

REPOSITORY = Path(__file__).resolve().parent.parent
SAFE_WORD = re.compile(r"scrypt(\$[1-9]\d*){3}\$[A-Za-z0-9+/]{22,}={0,2}"
                       r"\$[A-Za-z0-9+/]{40,}={0,2}")
GRAPH = "/graphspaces/DEFAULT/graphs/hugegraph"
AUTH = "/graphspaces/DEFAULT/auth"
PROJECT_PORT = 8080   # the project server is never a target of these checks
VIOLATIONS = ("g.V().hasLabel('person').outE('has_account').inV().as('a')."
              "inE('session_created_by').outV().as('s')."
              "outE('session_used_service').inV().as('svc')."
              "not(select('a').out('has_role').out('grants_permission').out('applies_to')."
              "where(eq('svc'))).select('s').id().dedup()")


def load_secrets(path):
    values = dict(line.strip().split("=", 1) for line in Path(path).read_text("utf-8")
                  .splitlines() if "=" in line and not line.lstrip().startswith("#"))
    values = {key: value.strip().strip("\"'") for key, value in values.items()}
    for key in ("HUGEGRAPH_ADMIN_PASSWORD", "PII_ENCRYPTION_KEY"):
        if not values.get(key):
            raise SystemExit(f"ERROR: {key} is missing in {path}")
    return values


class Server:
    def __init__(self, url, user=None, password=None):
        self.url = url
        self.session = requests.Session()
        self.session.trust_env = False   # no proxy or netrc settings
        if user:
            self.session.auth = (user, password)

    def request(self, method, path, **options):
        return self.session.request(method, self.url + path, timeout=60,
                                    allow_redirects=False, **options)

    def get(self, path, **parameters):
        response = self.request("GET", path, params=parameters)
        response.raise_for_status()
        return response.json()

    def gremlin(self, query):
        response = self.request("POST", "/gremlin", json={
            "gremlin": query,
            "aliases": {"graph": "DEFAULT-hugegraph", "g": "__g_DEFAULT-hugegraph"}})
        response.raise_for_status()
        return response.json()["result"]["data"]


class Report:
    def __init__(self):
        self.results = []

    def add(self, check, status, detail=""):
        """status: PASS, FAIL, REVIEW (a person must look at it) or NOT TESTED."""
        self.results.append({"check": check, "status": status, "detail": str(detail)})
        print(f"  {status:10} {check}" + (f": {detail}" if detail else ""))

    def expect(self, check, condition, detail=""):
        self.add(check, "PASS" if condition else "FAIL", detail)

    def compare(self, check, expected, found):
        """Missing entries fail. Additional entries need a decision."""
        missing, extra = sorted(expected - found), sorted(found - expected)
        self.expect(f"{check}: all configured entries exist", not missing,
                    missing or len(expected))
        if extra:
            self.add(f"{check}: entries not in the configuration", "REVIEW", extra)


def check_logins(report, url, admin_password):
    probe = f"{GRAPH}/schema/vertexlabels"
    report.expect("request without password refused",
                  Server(url).request("GET", probe).status_code == 401)
    report.expect("wrong password refused", Server(url, "admin", admin_password + "x")
                  .request("GET", probe).status_code == 401)
    admin = Server(url, "admin", admin_password)
    status = admin.request("GET", probe).status_code
    report.expect("administrator password of backup time accepted", status == 200,
                  f"HTTP {status}")
    return admin if status == 200 else None


def check_schema(report, admin, config):
    schema = {}
    for path, key in (("propertykeys", "property_keys"), ("vertexlabels", "vertices"),
                      ("edgelabels", "edges"), ("indexlabels", "indexes")):
        schema[path] = admin.get(f"{GRAPH}/schema/{path}")[path]
        expected = {e if isinstance(e, str) else e["name"] for e in config[key]}
        report.compare(f"schema {path} (names only)", expected,
                       {e["name"] for e in schema[path]})
    return schema


def check_data(report, admin):
    for kind, query in (("vertices", "g.V().groupCount().by(label)"),
                        ("edges", "g.E().groupCount().by(label)")):
        counts = (admin.gremlin(query) or [{}])[0]
        report.expect(f"{kind} readable", sum(counts.values()) > 0, dict(sorted(counts.items())))
    report.add("sessions that violate the authorization rule", "REVIEW",
               len(admin.gremlin(VIOLATIONS)))


def check_indexes(report, admin, indexes):
    """An indexed query must return an element that has the searched value."""
    broken, tested = [], 0
    for index in indexes:
        kind = "vertices" if index["base_type"] == "VERTEX_LABEL" else "edges"
        path, label = f"{GRAPH}/graph/{kind}", index["base_value"]
        sample = next((e for e in admin.get(path, label=label, limit=100)[kind]
                       if all(f in e.get("properties", {}) for f in index["fields"])), None)
        if sample is None:
            continue
        tested += 1
        wanted = {f: sample["properties"][f] for f in index["fields"]}
        response = admin.request("GET", path, params={
            "label": label, "properties": json.dumps(wanted), "limit": 100000})
        if not response.ok or sample["id"] not in {e["id"] for e in response.json()[kind]}:
            broken.append(index["name"])
    report.expect("indexed queries return the stored elements", tested and not broken,
                  broken or f"{tested} of {len(indexes)} indexes had data to test")


def check_access_rules(report, admin, rules):
    users = {u["id"]: u["user_name"] for u in admin.get(f"{AUTH}/users", limit=-1)["users"]}
    groups = {g["id"]: g["group_name"]
              for g in admin.get("/auth/groups", limit=-1)["groups"]}
    targets = {t["id"]: t for t in admin.get(f"{AUTH}/targets", limit=-1)["targets"]}
    names = {i: t["target_name"] for i, t in targets.items()}

    def resources(value):
        value = json.loads(value) if isinstance(value, str) else value or []
        if isinstance(value, dict):   # server 1.8.0 groups them by type and label
            value = [item for group in value.values() for item in group]
        return frozenset((item["type"], item.get("label") or "*") for item in value)

    report.compare("users", {u["name"] for u in rules["users"]} | {"admin"},
                   set(users.values()))
    report.compare("groups", {r["name"] for r in rules["roles"]}, set(groups.values()))
    report.compare("targets with their resources",
                   {f"{t['name']} {sorted(resources(t['target_details']))}"
                    for t in rules["targets"]},
                   {f"{t['target_name']} {sorted(resources(t.get('target_resources')))}"
                    for t in targets.values()})
    report.compare("permissions",
                   {f"{r['name']} {p['target']} {op}" for r in rules["roles"]
                    for p in r["permissions"] for op in p["operations"]},
                   {f"{groups.get(a['group'])} {names.get(a['target'])} {a['access_permission']}"
                    for a in admin.get(f"{AUTH}/accesses", limit=-1)["accesses"]})
    report.compare("memberships", {f"{u['name']} in {u['role']}" for u in rules["users"]},
                   {f"{users.get(b['user'])} in {groups.get(b['group'])}"
                    for b in admin.get(f"{AUTH}/belongs", limit=-1)["belongs"]})


def lists_vertices(response):
    try:
        return isinstance(response.json()["vertices"], list)
    except (ValueError, KeyError, TypeError):
        return False


def check_viewer_write(report, client):
    """The one write request. It must be refused with 403."""
    answer = client.request("POST", f"{GRAPH}/graph/vertices", json={
        "label": "department", "properties": {"name": "recovery-check"}})
    if answer.status_code == 403:
        report.add("viewer cannot write", "PASS", "HTTP 403")
    elif answer.ok:
        report.add("viewer cannot write", "FAIL",
                   f"UNEXPECTED MODIFICATION: the write was accepted (HTTP "
                   f"{answer.status_code}). A vertex 'recovery-check' was added to the "
                   "recovered database and its access rules are wrong. Do not use it.")
    else:
        report.add("viewer cannot write", "FAIL",
                   f"refusal not confirmed (HTTP {answer.status_code})")


def check_user_logins(report, url, values, rules):
    """Every configured role may read session vertices, so a working login
    answers 200 with a list of vertices. Anything else fails."""
    for user in rules["users"]:
        viewer = user["role"] == "viewer"
        password = values.get(user["password_env"])
        client = Server(url, user["name"], password) if password else None
        works = False
        if client:
            response = client.request("GET", f"{GRAPH}/graph/vertices",
                                      params={"label": "session", "limit": 1})
            works = response.status_code == 200 and lists_vertices(response)
            report.expect(f"login and session read of {user['name']}", works,
                          f"HTTP {response.status_code}")
        else:
            report.add(f"login and session read of {user['name']}", "NOT TESTED",
                       "no password given")
        if viewer and works:
            check_viewer_write(report, client)
        elif viewer:
            report.add("viewer cannot write", "NOT TESTED", "no working viewer login")


def check_protected_values(report, admin, key):
    people = admin.get(f"{GRAPH}/graph/vertices", label="person", limit=100000)["vertices"]
    cipher, readable = Fernet(key.encode()), 0
    tokens = [p["properties"]["pii"] for p in people if p["properties"].get("pii")]
    for token in tokens:
        try:
            cipher.decrypt(token.encode())
            readable += 1
        except InvalidToken:
            pass
    report.expect("encrypted values readable with the field key",
                  tokens and readable == len(tokens), f"{readable}/{len(tokens)}")
    words = [p["properties"]["safe_word"] for p in people if p["properties"].get("safe_word")]
    formatted = sum(bool(SAFE_WORD.fullmatch(str(word))) for word in words)
    check = "safe words have the scrypt hash format (words not verified)"
    if words:
        report.expect(check, formatted == len(words), f"{formatted}/{len(words)}")
    else:
        report.add(check, "REVIEW", "no safe words are stored")


def outcome(results):
    """'failed', 'incomplete' (a check could not run) or 'passed'."""
    statuses = {result["status"] for result in results}
    return "failed" if "FAIL" in statuses else \
        "incomplete" if "NOT TESTED" in statuses else "passed"


def exit_code(results):
    return {"failed": common.FAILED, "incomplete": common.NOT_VERIFIED,
            "passed": common.OK}[outcome(results)]


def run_checks(url, secrets_file, project=REPOSITORY):
    values = load_secrets(secrets_file)
    config = json.loads((project / "json" / "graph_schema.json").read_text("utf-8"))
    rules = json.loads((project / "json" / "rbac.json").read_text("utf-8"))
    report = Report()
    try:
        admin = check_logins(report, url, values["HUGEGRAPH_ADMIN_PASSWORD"])
        if admin:
            schema = check_schema(report, admin, config)
            check_data(report, admin)
            check_indexes(report, admin, schema["indexlabels"])
            check_access_rules(report, admin, rules)
            check_user_logins(report, url, values, rules)
            check_protected_values(report, admin, values["PII_ENCRYPTION_KEY"])
        else:   # nothing else can be checked without the administrator login
            report.add("database content and access rules", "NOT TESTED")
    except (requests.RequestException, ValueError, KeyError, TypeError) as problem:
        report.add("checks stopped by an unexpected answer", "FAIL",
                   f"{type(problem).__name__}: {str(problem)[:200]}")
    count = [r["status"] for r in report.results].count
    print(f"checks: {len(report.results)}, failed: {count('FAIL')}, not tested: "
          f"{count('NOT TESTED')}, to review: {count('REVIEW')}")
    print(f"functional verification: {outcome(report.results).upper()}. An administrator "
          "review is required before any use.")
    return report.results


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--secrets", required=True)
    arguments = parser.parse_args()
    if arguments.port == PROJECT_PORT:
        raise SystemExit(f"ERROR: port {PROJECT_PORT} belongs to the project database")
    results = run_checks(f"http://127.0.0.1:{arguments.port}",
                         Path(arguments.secrets).expanduser())
    if outcome(results) == "failed":
        print("NOT READY FOR USE: stop this recovery server and examine the failed checks.")
    return exit_code(results)


if __name__ == "__main__":
    sys.exit(main())
