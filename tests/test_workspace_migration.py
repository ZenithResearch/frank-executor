"""Explicit owner receipt migration; unit metadata is not Native authority."""
import asyncio
import copy
import hashlib
import json
from pathlib import Path

import pytest

from frank_executor.journal import Journal
from frank_executor.model import Rejected, canonical
from frank_executor.workspace_cli import (
    CleanupUnresolved, Operation, arguments, bind_journal, load_profile, migrate_binding, run,
)


OBSERVATION = {
    "expected_store": {"store_id": "123e4567-e89b-42d3-a456-426614174000",
                       "dataset_epoch": "d2483146-3f67-4d03-ac20-b6615be6dc8c"},
    "pin": {"process_id": "fixture-process", "process_version": "fixture-v1", "compilation_hash": "a" * 64},
    "run_id": "fixture-run",
}
OBSERVATION_PINS = {
    "store.describe": "c9d58184aeb39d8e4114961b56e8d7022560add463a4ce332be56f312ba64559",
    "version.graph": "adb729fdd5dec49394cba9d7b5c4039e6448fe632f6a746411b72d45f1188604",
    "run.observation": "a6cd76972a80cf45522e83e1db077d70b7cae386f2f127dc78f43030d866b70b",
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def write(selected, value, mode=0o600):
    missing=[];parent=selected.parent
    while not parent.exists():missing.append(parent);parent=parent.parent
    for parent in reversed(missing):parent.mkdir(mode=0o700)
    selected.write_bytes(value if type(value) is bytes else canonical(value))
    selected.chmod(mode)
    return selected


def selected(path):
    return {"path":str(path), "sha256":sha(path.read_bytes())}


def fixtures(tmp_path, *, observation_transition=None, provider=False):
    tmp_path.mkdir(mode=0o700, exist_ok=True)
    tmp_path.chmod(0o700)
    (tmp_path/"data").mkdir(mode=0o700)
    executable=write(tmp_path/"native/castalia-wallet-service", b"inspected unit artifact", 0o500)
    verifier=write(tmp_path/"native/process-runtime-secs-check", b"inspected verifier fixture", 0o500)
    public="ab"*32
    holder={"schema":"castalia.wallet-service-custody-state.v1", "store_id":"a"*32,
        "subject_id":"service:frank-workspace", "purpose":"secs-service-holder-proof.v1",
        "application":"runtime", "state_revision":2, "key_generation":1,
        "key_id":"holder-v1", "public_key_hex":public, "public_key_sha256":sha(bytes.fromhex(public)),
        "state":"active", "created_at":90, "key_created_at":90, "published_at":100,
        "not_before":90, "not_after":999999, "revoked_at":None,
        "previous_state_sha256":"b"*64, "owner_input_sha256":"c"*64}
    issuer={"node_id":"node:workspace-command-issuer", "key_id":"issuer:workspace-command-v1", "public_key_hex":"cd"*32}
    authoring=[("process.draft.put","processes/","prefix"), ("process.publish","processes/","prefix"),
               ("process.get","processes/","prefix"), ("version.get","versions/","prefix"), ("events.list","events","exact")]
    handoff = "b" * 64
    run_id = f"handoff-{handoff[:48]}"
    provider_names = [
        ("handoff.consume", f"handoffs/{handoff}", "exact"), ("run.create", f"runs/{run_id}", "exact"),
        ("run.get", f"runs/{run_id}", "exact"), ("actor.register", "actors/actor", "exact"),
        ("work.list", "actors/actor/work", "exact"), ("artifact.put", "artifacts/", "prefix"),
        ("artifact.get", "artifacts/", "prefix"), ("receipt.get", "receipts/", "prefix"),
        *((op, f"runs/{run_id}/steps/", "prefix") for op in (
            "executor.claim", "executor.heartbeat", "executor.complete", "executor.fail", "executor.release",
            "executor.effect.intent", "executor.effect.dispatch", "executor.effect.observe", "output.get", "attempt.get",
        )),
    ]

    def generation(generation, start, end, h, predecessor, *, scope):
        base=tmp_path/"authority" if generation==1 else tmp_path/"authority/renewals"/str(generation)
        configs=base/"config"
        provider_generation = provider and generation > 1
        names = authoring + (provider_names if provider_generation else [])
        if scope is not None:
            names += [("store.describe", "store", "exact"),
                      ("version.graph", f"versions/{scope['pin']['process_version']}/graph", "exact"),
                      ("run.observation", f"runs/{scope['run_id']}/observation", "exact")]
        pin={"schema":"secs.wallet-current-startup-pin.v2", "store_id":h["store_id"],
            "minimum_state_revision":h["state_revision"], "minimum_key_generation":h["key_generation"],
            "expected_wallet_reference_sha256":str(generation)*64}
        native={"schema":"secs.service-authority-configuration.v1", "wallet_root":str(tmp_path/"authority/wallet"),
            "wallet_observation_pin":pin, "native_root":str(tmp_path/"authority/native"),
            "native_generation":generation, "native_sha256":str(generation+2)*64,
            "issuer_root":str(tmp_path/"authority/command-issuer"), "issuer_node_id":issuer["node_id"],
            "issuer_key_id":issuer["key_id"], "issuer_public_key_hex":issuer["public_key_hex"],
            "journal_root":str(tmp_path/"authority/command-journal"), "maximum_ttl":30,
            "journal_capacity":"local_review_pilot_512"}
        native_path=write(configs/"command-authority.json",native)
        wallet={"schema":"castalia.wallet-service-command.v1", "application":"runtime",
            "native_configuration":str(native_path), "native_configuration_sha256":sha(native_path.read_bytes()),
            "wallet_root":native["wallet_root"], "store_binding":{k:h[k] for k in ("store_id","subject_id","application","purpose")},
            "expected_state":{"state_revision":h["state_revision"], "state_sha256":sha(canonical(h))}}
        wallet["store_binding"]["minimum_revision"]=h["state_revision"]
        if scope is not None:
            wallet["schema"] = "castalia.wallet-service-command.runtime-owner-observation.v1"
            wallet["runtime_observation"] = scope
        wallet_path=write(configs/"wallet-command.json",wallet)
        policy={"schema":"runtime.receiver-policy.v1", "audience":"runtime://receiver-local",
            "keys":[{"key_id":issuer["key_id"], "public_key_hex":issuer["public_key_hex"],
                "status":"active", "production_authority":True, "not_before":start, "not_after":end, "revoked_at":None}],
            "descriptors":[{"operation":"runtime."+n+".v1", "fingerprint":OBSERVATION_PINS.get(n, "f"*64),
                            "handler_id":("process-runtime.v1:" if n in OBSERVATION_PINS else "handler:")+n} for n,_,_ in names],
            "permissions":[{"subject_id":h["subject_id"],"key_id":h["key_id"],"operation":"runtime."+n+".v1",
                "resource":resource,"resource_match":kind,"effect":"allow","active":True,
                "not_before_ms":start*1000,"not_after_ms":end*1000} for n,resource,kind in names],
            "revoked_subject_keys":[]}
        policy_path=write(configs/"runtime-policy.json",policy)
        receiver={"schema":"runtime.receiver-configuration.v1", "audience":policy["audience"],
            "native_verifier":{"executable":str(verifier),"sha256":sha(verifier.read_bytes())},
            "policy_file":str(policy_path)}
        write(configs/"runtime-receiver.json",receiver)
        receipt={"schema":"castalia.wallet-workspace-setup-complete.v1" if generation==1 else "castalia.wallet-workspace-renewal-complete.v1",
            "plan_sha256":str(generation+4)*64, "root":str(tmp_path),"holder":h,
            "native_generation":generation,"native_sha256":native["native_sha256"],"command_issuer":issuer,
            "configuration_hashes":{p.name:sha(p.read_bytes()) for p in configs.iterdir()},
            "not_before":start,"not_after":end,"identity_not_after":h["not_after"],
            "journal_capacity":"local_review_pilot_512","scope":"five authoring/catalog operations in one isolated Runtime store; events are store scoped",
            "activation":False,"service_started":False,"runtime_store_initialized":False,"process_created":False,"run_created":False}
        if predecessor:receipt["previous_complete"]=predecessor
        if provider_generation:
            receipt.update(scope="finite Frank Hermes pilot for one exact handoff, derived Run and Actor; authoring/catalog retained",
                           actor_id="actor", run_id=run_id, handoff_id=handoff)
        if scope is not None:
            receipt["runtime_observation"] = scope
        complete=write(base/"COMPLETE.json",receipt)
        master={"schema":"frank.workspace.v1", "runtime_endpoint":"http://127.0.0.1:8292",
            "journal":str(tmp_path/"data/frank-workspace.db"),"wallet":{"executable":str(executable),
                "executable_sha256":sha(executable.read_bytes()),"configuration":str(wallet_path),
                "configuration_sha256":sha(wallet_path.read_bytes())}}
        master_path=write(tmp_path/("master-"+str(generation)+".json"),master)
        return complete,master_path
    scopes = [None] * (2 if provider else 1)
    if observation_transition in {"rollback", "refresh"}:
        scopes.append(OBSERVATION)
    scopes.append(OBSERVATION if observation_transition in {"enable", "refresh"} else None)
    generations = []
    for index, scope in enumerate(scopes, start=1):
        start = index * 1000 - 900
        previous = selected(generations[-1][0]) if generations else None
        if previous:
            holder = {**holder, "state_revision": holder["state_revision"] + 1, "published_at": start,
                      "previous_state_sha256": sha(canonical(holder)), "owner_input_sha256": "d" * 64}
        generations.append(generation(index, start, start + 900, holder, previous, scope=scope))
    (old_receipt,old_master),(new_receipt,new_master) = generations[-2:]
    descriptor={"schema":"frank.workspace-migration.v1","previous_configuration":selected(old_master),
        "previous_complete":selected(old_receipt),"renewed_complete":selected(new_receipt)}
    if observation_transition == "rollback":
        descriptor.update(schema="frank.workspace-observation-rollback.v1", runtime_observation=copy.deepcopy(OBSERVATION))
    profile=load_profile(str(new_master),sha(new_master.read_bytes()))
    old_profile=load_profile(str(old_master),sha(old_master.read_bytes()))
    journal=Journal(profile.value["journal"]);bind_journal(old_profile,journal)
    return profile,descriptor,journal


def invoke(profile,descriptor):
    return migrate_binding(profile,descriptor,sha(canonical(descriptor)))


def test_explicit_migration_preserves_observed_and_all_existing_rows(tmp_path):
    profile,descriptor,journal=fixtures(tmp_path)
    journal.command({"request_id":"observed","operation":"process.publish","original":"not replayed"})
    journal.command_result("observed",{"original":"old acknowledgement"})
    journal.cursor("retained","17")
    before=journal.saved_command("observed")
    receipt=invoke(profile,descriptor)
    assert receipt["schema"]=="frank.workspace-migration-result.v1" and receipt["commands_preserved"]
    assert not receipt["duplicate"] and receipt["configuration_sha256"]==profile.config_sha256
    assert journal.saved_command("observed")==before and journal.cursor("retained")=="17"
    bind_journal(profile,journal)
    assert invoke(profile,descriptor)=={**receipt,"duplicate":True}
    with journal.connection() as db:assert db.execute("SELECT COUNT(*) FROM workspace_migrations").fetchone()[0]==1


def test_pending_denies_migration_without_altering_original_intent(tmp_path):
    profile,descriptor,journal=fixtures(tmp_path)
    journal.command({"request_id":"unknown","operation":"process.publish","original":"not replayed"})
    before=journal.saved_command("unknown")
    with pytest.raises(Rejected,match="unresolved"):
        invoke(profile,descriptor)
    assert journal.saved_command("unknown")==before
    with journal.connection() as db:
        assert db.execute("SELECT configuration_sha256 FROM workspace_binding").fetchone()[0]==descriptor["previous_configuration"]["sha256"]


@pytest.mark.parametrize("change",["endpoint","journal","executable","executable-pin"])
def test_migration_rejects_composition_retarget_without_changing_binding(tmp_path,change):
    profile,descriptor,journal=fixtures(tmp_path)
    value=profile.value
    if change=="endpoint":value["runtime_endpoint"]="http://127.0.0.1:8293"
    elif change=="journal":value["journal"]=str(tmp_path/"data/other.db")
    elif change=="executable":value["wallet"]["executable"]=str(tmp_path/"other")
    else:value["wallet"]["executable_sha256"]="0"*64
    # Retarget rejection is independent of artifact availability.
    from frank_executor.workspace_cli import Profile
    altered=Profile(profile.selected,sha(canonical(value)),canonical(value))
    with pytest.raises(Rejected):invoke(altered,descriptor)
    with journal.connection() as db:assert db.execute("SELECT configuration_sha256 FROM workspace_binding").fetchone()[0]==descriptor["previous_configuration"]["sha256"]


def update_receipt(descriptor, callback):
    p=Path(descriptor["renewed_complete"]["path"]);value=json.loads(p.read_bytes());callback(value);write(p,value)
    descriptor["renewed_complete"]=selected(p)


@pytest.mark.parametrize("provider", [False, True], ids=["authoring", "provider"])
@pytest.mark.parametrize("transition", ["enable", "refresh", "rollback"])
def test_observation_handoff_preserves_exact_settled_command_and_receipt(tmp_path, monkeypatch, provider, transition):
    profile, descriptor, journal = fixtures(tmp_path, observation_transition=transition, provider=provider)
    selection = descriptor["previous_configuration"]
    predecessor = load_profile(selection["path"], selection["sha256"])
    command = {"request_id": "legacy-reviewed", "operation": "actor.register" if provider else "process.draft.put"}
    journal.command(command)
    journal.command_result("legacy-reviewed", {"receipt": "legacy exact observed result"})
    original = journal.saved_command("legacy-reviewed")
    monkeypatch.setattr("subprocess.Popen", lambda *args, **kwargs: pytest.fail("migration launched Wallet"))
    monkeypatch.setattr("frank_executor.workspace_cli.RuntimeClient",
                        lambda *args, **kwargs: pytest.fail("migration opened Runtime HTTP"))
    result = invoke(profile, descriptor)
    assert result["commands_preserved"] and not result["duplicate"]
    assert invoke(profile, descriptor) == {**result, "duplicate": True}
    assert journal.saved_command("legacy-reviewed") == original
    bind_journal(profile, journal)
    with pytest.raises(Rejected, match="another configuration"):
        bind_journal(predecessor, journal)


@pytest.mark.parametrize("change", ["extra-read", "scope-prefix", "different-version-resource", "different-handler",
                                     "different-descriptor-pin", "legacy-provider-run", "legacy-order", "fake-helper"])
def test_observation_handoff_rejects_rehashed_deltas_and_preserves_the_bound_journal(tmp_path, change):
    profile, descriptor, journal = fixtures(tmp_path, observation_transition="enable", provider=True)
    files = Path(descriptor["renewed_complete"]["path"]).parent / "config"
    if change == "fake-helper":
        replacement = write(tmp_path / "native/replacement", b"different executable with old grant pins", 0o500)
        replacement.replace(tmp_path / "native/process-runtime-secs-check")
    else:
        policy_path = files / "runtime-policy.json"
        policy = json.loads(policy_path.read_bytes())
        if change == "extra-read":
            policy["permissions"].append({**policy["permissions"][-1], "operation": "runtime.handoff.inspect.v1"})
        if change == "scope-prefix":
            policy["permissions"][-1]["resource_match"] = "prefix"
        if change == "different-version-resource":
            policy["permissions"][-2]["resource"] = "versions/different/graph"
        if change == "different-handler":
            policy["descriptors"][-1]["handler_id"] = "process-runtime.v1:run.get"
        if change == "different-descriptor-pin":
            policy["descriptors"][-1]["fingerprint"] = "0" * 64
        if change == "legacy-provider-run":
            next(rule for rule in policy["permissions"] if rule["operation"] == "runtime.run.get.v1")["resource"] = "runs/different"
        if change == "legacy-order":
            policy["permissions"][0], policy["permissions"][1] = policy["permissions"][1], policy["permissions"][0]
        write(policy_path, policy)
        update_receipt(descriptor, lambda receipt: receipt["configuration_hashes"].update(
            {"runtime-policy.json": sha(policy_path.read_bytes())}))
    with pytest.raises(Rejected):
        invoke(profile, descriptor)
    with journal.connection() as db:
        assert db.execute("SELECT configuration_sha256 FROM workspace_binding").fetchone()[0] == descriptor["previous_configuration"]["sha256"]


def test_observation_refresh_and_inverse_require_the_exact_reviewed_predecessor_scope(tmp_path):
    refresher, refresh, journal = fixtures(tmp_path / "refresh", observation_transition="refresh")
    update_receipt(refresh, lambda receipt: receipt["runtime_observation"].update(run_id="different-run"))
    with pytest.raises(Rejected, match="remove or change"):
        invoke(refresher, refresh)
    with journal.connection() as db:
        assert db.execute("SELECT configuration_sha256 FROM workspace_binding").fetchone()[0] == refresh["previous_configuration"]["sha256"]

    rollback, inverse, journal = fixtures(tmp_path / "rollback", observation_transition="rollback")
    wrong = copy.deepcopy(inverse)
    wrong["runtime_observation"]["run_id"] = "different-run"
    with pytest.raises(Rejected, match="exact predecessor observation target"):
        invoke(rollback, wrong)
    ordinary = {key: item for key, item in inverse.items() if key != "runtime_observation"}
    ordinary["schema"] = "frank.workspace-migration.v1"
    with pytest.raises(Rejected, match="remove or change"):
        invoke(rollback, ordinary)
    with journal.connection() as db:
        assert db.execute("SELECT configuration_sha256 FROM workspace_binding").fetchone()[0] == inverse["previous_configuration"]["sha256"]
    assert invoke(rollback, inverse)["commands_preserved"]


def test_provider_observation_handoff_requires_pending_legacy_command_to_stay_with_its_original_binding(tmp_path):
    profile, descriptor, journal = fixtures(tmp_path, observation_transition="enable", provider=True)
    journal.command({"request_id": "pending-provider-command", "operation": "actor.register"})
    retained = journal.saved_command("pending-provider-command")
    with pytest.raises(Rejected, match="unresolved intents"):
        invoke(profile, descriptor)
    assert journal.saved_command("pending-provider-command") == retained
    with journal.connection() as db:
        assert db.execute("SELECT configuration_sha256 FROM workspace_binding").fetchone()[0] == descriptor["previous_configuration"]["sha256"]


@pytest.mark.parametrize("change",["holder-key","holder-store","holder-lineage","issuer","generation","predecessor","window","scope","activation"])
def test_migration_rejects_identity_scope_lineage_and_window_changes(tmp_path,change):
    profile,descriptor,journal=fixtures(tmp_path)
    def mutate(r):
        if change=="holder-key":r["holder"]["public_key_hex"]="ef"*32
        elif change=="holder-store":r["holder"]["store_id"]="e"*32
        elif change=="holder-lineage":r["holder"]["previous_state_sha256"]="0"*64
        elif change=="issuer":r["command_issuer"]["key_id"]="other"
        elif change=="generation":r["native_generation"]=3
        elif change=="predecessor":r["previous_complete"]["sha256"]="0"*64
        elif change=="window":r["not_after"]=r["not_before"]+3601
        elif change=="scope":r["scope"]="extra commands"
        else:r["activation"]=True
    update_receipt(descriptor,mutate)
    with pytest.raises(Rejected):invoke(profile,descriptor)
    with journal.connection() as db:assert db.execute("SELECT configuration_sha256 FROM workspace_binding").fetchone()[0]==descriptor["previous_configuration"]["sha256"]


def test_rehashed_policy_widening_denies_even_with_same_scope_prose(tmp_path):
    profile,descriptor,journal=fixtures(tmp_path)
    rpath=Path(descriptor["renewed_complete"]["path"]);policy=rpath.parent/"config/runtime-policy.json"
    value=json.loads(policy.read_bytes());value["permissions"][0]["resource"]="";write(policy,value)
    update_receipt(descriptor,lambda r:r["configuration_hashes"].update({"runtime-policy.json":sha(policy.read_bytes())}))
    with pytest.raises(Rejected):invoke(profile,descriptor)


def test_migration_requires_existing_exact_bound_journal_and_closed_pinned_evidence(tmp_path):
    profile,descriptor,journal=fixtures(tmp_path)
    wrong=copy.deepcopy(descriptor);wrong["previous_configuration"]["sha256"]="0"*64
    with pytest.raises(Rejected):invoke(profile,wrong)
    wrong=copy.deepcopy(descriptor);wrong["automatic"]=True
    with pytest.raises(Rejected):invoke(profile,wrong)
    Path(journal.path).unlink()
    with pytest.raises(Rejected):invoke(profile,descriptor)
    assert not Path(journal.path).exists()


def test_cli_migration_never_launches_wallet_or_runtime_and_cleanup_blocks_reentry(tmp_path,monkeypatch):
    profile,descriptor,journal=fixtures(tmp_path)
    body=write(tmp_path/"migration.json",descriptor)
    monkeypatch.setattr("subprocess.Popen",lambda *a,**kw:pytest.fail("migration launched subprocess"))
    monkeypatch.setattr("frank_executor.workspace_cli.RuntimeClient",lambda *a,**kw:pytest.fail("migration opened HTTP"))
    _,args=arguments(["migrate-binding","--config",str(profile.selected),"--config-sha256",profile.config_sha256,
        "--input",str(body),"--input-sha256",sha(body.read_bytes())])
    op=Operation(profile,"get")
    with pytest.raises(CleanupUnresolved):asyncio.run(run(args))
    op.finish()
    assert asyncio.run(run(args))["configuration_sha256"]==profile.config_sha256
    assert not (tmp_path/"data/frank-workspace-cleanup.json").exists()


def test_renewal_readiness_is_read_only_and_accepts_exact_old_snapshot(tmp_path,monkeypatch):
    from frank_executor.workspace_cli import renewal_ready
    profile,descriptor,journal=fixtures(tmp_path)
    old=descriptor["previous_configuration"]
    previous=load_profile(old["path"],old["sha256"])
    snapshot=write(tmp_path/"old-master-snapshot.json",previous.raw)
    previous=load_profile(str(snapshot),old["sha256"])
    before=Path(journal.path).read_bytes()
    monkeypatch.setattr(Journal,"__init__",lambda *a,**kw:pytest.fail("readiness configured journal"))
    monkeypatch.setattr("subprocess.Popen",lambda *a,**kw:pytest.fail("readiness launched child"))
    receipt=renewal_ready(previous)
    assert receipt["ready"] and receipt["journal"]=="bound" and receipt["pending_commands"]==0
    assert Path(journal.path).read_bytes()==before
    assert not (tmp_path/"data/frank-workspace-cleanup.json").exists()
    with pytest.raises(Rejected,match="bound"):renewal_ready(profile)
    Path(journal.path).unlink()
    assert renewal_ready(previous)["journal"]=="absent"
    assert not Path(journal.path).exists()


@pytest.mark.parametrize("state",["pending","unknown","observed-without-response","effect","cleanup"])
def test_renewal_readiness_denies_unresolved_without_clearing_it(tmp_path,state):
    from frank_executor.workspace_cli import renewal_ready
    profile,descriptor,journal=fixtures(tmp_path);old=descriptor["previous_configuration"]
    previous=load_profile(old["path"],old["sha256"])
    if state=="cleanup":
        write(tmp_path/"data/frank-workspace-cleanup.json",{"retained":True})
    elif state=="effect":
        journal.delivery("existing",{"retained":"effect"})
    else:
        journal.command({"request_id":"pending","retained":"exact"})
        if state!="pending":
            with journal.connection() as db:
                db.execute("UPDATE commands SET state=?",("observed" if state=="observed-without-response" else state,))
    before=Path(journal.path).read_bytes()
    with pytest.raises((Rejected,CleanupUnresolved)):renewal_ready(previous)
    assert Path(journal.path).read_bytes()==before
    if state=="cleanup":assert (tmp_path/"data/frank-workspace-cleanup.json").exists()


def test_readiness_cli_accepts_no_mutation_payload(tmp_path):
    profile,descriptor,journal=fixtures(tmp_path);old=descriptor["previous_configuration"]
    argv=["check-renewal","--config",old["path"],"--config-sha256",old["sha256"]]
    _,args=arguments(argv)
    assert asyncio.run(run(args))["ready"]
    with pytest.raises(SystemExit):arguments(argv+["--input","/extra","--input-sha256","a"*64])


@pytest.mark.parametrize("binding",["absent","malformed"])
def test_rejected_migration_preserves_unbound_or_malformed_database_bytes(tmp_path,binding):
    import sqlite3
    from frank_executor.journal import APP_ID
    profile,descriptor,journal=fixtures(tmp_path)
    selected=Path(journal.path);selected.unlink()
    db=sqlite3.connect(selected)
    try:
        db.execute("PRAGMA application_id="+str(APP_ID))
        db.execute("CREATE TABLE owner_history(retained TEXT)")
        db.execute("INSERT INTO owner_history VALUES ('exact original')")
        if binding=="malformed":db.execute("CREATE TABLE workspace_binding(unexpected TEXT)")
        db.commit()
    finally:db.close()
    selected.chmod(0o600)
    before=selected.read_bytes()
    with pytest.raises((Rejected,sqlite3.Error)):invoke(profile,descriptor)
    assert selected.read_bytes()==before
    db=sqlite3.connect(selected)
    try:
        assert db.execute("SELECT retained FROM owner_history").fetchall()==[("exact original",)]
        assert db.execute("SELECT 1 FROM sqlite_master WHERE name='commands'").fetchone() is None
    finally:db.close()


@pytest.mark.parametrize("kind",["command","delivery"])
@pytest.mark.parametrize("action",["readiness","migration"])
def test_null_retained_state_cannot_bypass_zero_unresolved_precondition(tmp_path,kind,action):
    from frank_executor.workspace_cli import renewal_ready
    profile,descriptor,journal=fixtures(tmp_path)
    with journal.connection() as db:
        if kind=="command":
            db.execute("DROP TABLE commands")
            db.execute("CREATE TABLE commands(request_id TEXT PRIMARY KEY,body TEXT,digest TEXT,state TEXT,response TEXT)")
            db.execute("INSERT INTO commands VALUES ('null-state','{}',?,NULL,'{}')",(sha(b'{}'),))
        else:
            db.execute("DROP TABLE deliveries")
            db.execute("CREATE TABLE deliveries(effect_key TEXT PRIMARY KEY,work TEXT,digest TEXT,state TEXT,result TEXT)")
            db.execute("INSERT INTO deliveries VALUES ('null-state','{}',?,NULL,'{}')",(sha(b'{}'),))
    before=Path(journal.path).read_bytes()
    with pytest.raises(Rejected,match="unresolved"):
        if action=="migration":invoke(profile,descriptor)
        else:
            old=descriptor["previous_configuration"]
            renewal_ready(load_profile(old["path"],old["sha256"]))
    assert Path(journal.path).read_bytes()==before
