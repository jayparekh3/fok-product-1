"""ci/attest.py: the ONLY code that holds a product's attestation key (installed by a human; protected path).
Runs in the default-branch product-ci-attest workflow. Never imports or executes code from the agent's commit."""
import base64, hashlib, io, json, os, re, sys, urllib.request, zipfile

API = "https://api.github.com"
E = os.environ


def get(path, raw=False):
    req = urllib.request.Request(API + path, headers={"Authorization": f"Bearer {E['GITHUB_TOKEN']}",
                                                      "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        data = r.read()
    return data if raw else json.loads(data)


def contents(path, ref):
    d = get(f"/repos/{E['REPO']}/contents/{path}?ref={ref}")
    return base64.b64decode(d["content"])


def main():
    sha, branch = E["HEAD_SHA"], E["HEAD_BRANCH"]
    if not re.fullmatch(r"[0-9a-f]{40}", sha) or not re.fullmatch(r"agent/[a-z0-9][a-z0-9-]{0,60}", branch):
        sys.exit("refusing: not an agent branch commit")
    if E.get("WORKFLOW_PATH") != ".github/workflows/product-ci.yml":
        sys.exit("refusing: the triggering run is not the trusted product-ci workflow")
    trusted = contents(".github/workflows/product-ci.yml", E["DEFAULT_BRANCH"])
    if contents(".github/workflows/product-ci.yml", sha) != trusted:
        sys.exit("refusing: the agent commit carries a modified CI workflow")
    commit = get(f"/repos/{E['REPO']}/git/commits/{sha}")
    m = re.search(r"Proposal ([0-9a-f]{64})", commit.get("message", ""))
    if not m:
        sys.exit("refusing: the commit does not name a sealed proposal")
    arts = get(f"/repos/{E['REPO']}/actions/runs/{E['RUN_ID']}/artifacts")["artifacts"]
    art = next(a for a in arts if a["name"] == "results")
    z = zipfile.ZipFile(io.BytesIO(get(f"/repos/{E['REPO']}/actions/artifacts/{art['id']}/zip", raw=True)))
    res = json.loads(z.read("results.json"))
    if res.get("commit") != sha:
        sys.exit("refusing: results are for another commit")
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    key = load_pem_private_key(E["ATTEST_KEY_PEM"].encode(), None)
    subject = {"repo": E["REPO"], "commit": sha, "tree": commit["tree"]["sha"], "proposal_digest": m.group(1),
               "test_plan_sha256": hashlib.sha256(b"[]").hexdigest(),      # the trusted workflow runs discovery
               "workflow_sha256": hashlib.sha256(trusted).hexdigest()}
    body = {"v": 1, "subject": subject, "passed": res.get("unit_exit") == 0 and res.get("acceptance_exit") == 0,
            "summary_sha256": hashlib.sha256(str(res.get("summary", "")).encode()).hexdigest(), "run_id": E["RUN_ID"]}
    sig = key.sign(json.dumps(body, sort_keys=True, separators=(",", ":")).encode())
    json.dump({"body": body, "sig": base64.b64encode(sig).decode()}, open("attestation.json", "w"))
    print(json.dumps({"attested": sha, "passed": body["passed"]}))


if __name__ == "__main__":
    main()
