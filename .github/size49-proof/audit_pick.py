"""size49 audit picker: fenced-write records of the held objects from voter audit files.

usage: python3 -I audit_pick.py <namespace> <since-unix-ms> <name>=<audit.jsonl> [...]

Prints one line per record in <namespace> with timestampUnixMs >= since whose resource/subresource is
pods/binding or deployments/status (or deployments, replicasets: a stale write could land elsewhere):
  REC <voter> <code> <verb> <resource>/<subresource> <name> <timestampUnixMs> <user> | <compact JSON of the record, <=600 chars>
then one summary line: SUM binding409=N binding2xx=N status409=N status2xx=N other2xx=N lines=N bad=N
"""
import json
import sys


def main():
    ns, since = sys.argv[1], int(sys.argv[2])
    c = {"binding409": 0, "binding2xx": 0, "status409": 0, "status2xx": 0, "other2xx": 0, "lines": 0, "bad": 0}
    for spec in sys.argv[3:]:
        voter, _, path = spec.partition("=")
        try:
            f = open(path, encoding="utf-8", errors="replace")
        except OSError:
            continue
        with f:
            for line in f:
                c["lines"] += 1
                try:
                    r = json.loads(line)
                except ValueError:
                    c["bad"] += 1
                    continue
                if not isinstance(r, dict) or r.get("namespace") != ns:
                    continue
                if int(r.get("timestampUnixMs") or 0) < since:
                    continue
                res, sub = r.get("resource") or "", r.get("subresource") or ""
                verb = r.get("verb") or ""
                if verb in ("get", "list", "watch"):
                    continue
                code = int(r.get("statusCode") or (r.get("responseStatus") or {}).get("code") or 0)
                kind = None
                if res == "pods" and sub == "binding":
                    kind = "binding"
                elif res == "deployments" and sub == "status":
                    kind = "status"
                elif res in ("deployments", "replicasets"):
                    kind = "other"
                if kind is None:
                    continue
                if code == 409 and kind != "other":
                    c[kind + "409"] += 1
                elif 200 <= code < 300:
                    c[kind + "2xx"] += 1
                user = (r.get("user") or {}).get("username", "")
                ts = int(r.get("timestampUnixMs") or 0)
                print(f"REC {voter} {code} {verb} {res}/{sub} {r.get('name', '') or '-'} {ts} {user or '-'} | "
                      + json.dumps(r, separators=(",", ":"), sort_keys=True)[:600])
    print("SUM " + " ".join(f"{k}={v}" for k, v in c.items()))


if __name__ == "__main__":
    main()
