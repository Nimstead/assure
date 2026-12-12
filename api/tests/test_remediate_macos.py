"""Nimstead doesn't change a Mac in V1 (tasks/todo-macos.md T7): every plan for one is refused, in the same words, before a
job row exists, so nothing can reach its agent."""

from sqlalchemy import func, select
from test_api import INV, user
from test_engine_macos import ROWS, mac

from nimstead import remediate
from nimstead.db import Advisory, RemediationJob, make_sessionmaker

WORDS = "Nimstead doesn't update macOS yet. Update with Software Update or your MDM; the next report closes these findings."


def setup(env):
    s = make_sessionmaker(env)()
    for (rid, pkg), rec in ROWS.items():
        if pkg == "macOS 26":
            s.merge(Advisory(id=rid, ecosystem="Apple", package=pkg, modified=rec["modified"], record=rec))
    s.commit()
    c = user(env)
    hosts = {}
    for name, eco, inv in (("mac-1", "macOS", mac("26.7.2", safari=None).to_doc()), ("web-1", "Debian:12", INV)):
        token = c.post("/api/enroll-tokens").json()["token"]
        a = c.post("/api/agent/enroll", json={"token": token, "hostname": name, "os_name": name, "ecosystem": eco}).json()
        assert c.post("/api/agent/inventory", json=inv, headers={"Authorization": f"Bearer {a['agent_key']}"}).status_code == 200
        hosts[name] = a["asset_id"]
    return c, s, hosts


def jobs(s):
    s.expire_all()
    return s.scalar(select(func.count()).select_from(RemediationJob))


def test_fix_path_says_a_mac_finding_isnt_plannable_in_the_same_words():
    assert remediate.fix_path("Apple", "macOS 26") == {"fix": None, "plannable": False, "person_only": False, "forward_only": False, "refusal": WORDS}
    assert remediate.fix_path("Debian:12", "openssl")["refusal"] is None


def test_a_single_plan_for_a_mac_is_refused_and_no_job_exists(env):
    c, s, hosts = setup(env)
    assert [f for f in c.get("/api/findings").json() if f["package"] == "macOS 26"]
    r = c.post("/api/remediation/jobs", json={"asset_id": hosts["mac-1"], "ecosystem": "Apple", "package": "macOS 26"})
    assert r.status_code in (400, 409, 422) and r.json()["detail"] == WORDS
    assert jobs(s) == 0
    [action] = [a for a in c.get("/api/summary").json()["top_actions"] if a["package"] == "macOS 26"]
    assert action["plannable"] is False and action["refusal"] == WORDS


def test_a_batch_plans_the_linux_part_and_names_the_refused_mac(env):
    c, s, hosts = setup(env)
    pkg = next(f["package"] for f in c.get("/api/findings").json() if f["ecosystem"] == "Debian:12" and f["fixed_version"])
    r = c.post("/api/remediation/jobs/batch", json={"asset_ids": [hosts["web-1"], hosts["mac-1"]], "ecosystem": "Debian:12", "package": pkg})
    body = r.json()
    assert [j["asset_id"] for j in body["jobs"]] == [hosts["web-1"]]
    assert body["errors"] == [{"asset_id": hosts["mac-1"], "error": WORDS}]
    assert jobs(s) == 1


def test_auto_mode_never_plans_for_a_mac(env):
    from nimstead.db import Asset, Org
    c, s, hosts = setup(env)
    mac_host = s.get(Asset, hosts["mac-1"])
    s.get(Org, mac_host.org_id).remediation_mode = "auto"
    s.commit()
    remediate.auto_remediate(s, mac_host)
    s.commit()
    assert jobs(s) == 0


APP_WORDS = "Nimstead doesn't update Mac apps yet. Update with the app's own updater or your MDM; the next report closes these findings."


def test_a_mac_apps_refusal_names_its_own_updater_not_software_update(env):
    # second review: a Chrome finding told the user to run Software Update, which never updates Chrome
    assert remediate.fix_path("MacApp", "google:chrome")["refusal"] == APP_WORDS
    c, s, hosts = setup(env)
    r = c.post("/api/remediation/jobs", json={"asset_id": hosts["mac-1"], "ecosystem": "MacApp", "package": "google:chrome"})
    assert r.status_code in (400, 409, 422) and r.json()["detail"] == APP_WORDS
    assert jobs(s) == 0
