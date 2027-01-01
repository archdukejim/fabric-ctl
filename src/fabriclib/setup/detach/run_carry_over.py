from fabriclib.backup.read_build import read_build
from fabriclib.carryover.carry_over import carry_over
from fabriclib.common.errors import ValidationError


def run_carry_over(ctx, record, save, key, carry=carry_over):
    """Purpose: the rest of setup's carry-over (manual 1.3.7.16.4 as built), once setup's last step is done: the
             parts that run on a set-up install (dns, plan, people, signin, machines), from the bundle the
             questions named,
             every line in the run's log. Setup itself is finished and stays so: a part that refuses, or a key no
             longer held, is said with the command that finishes it, and the run's result is not changed.
    Inputs:  ctx — SetupContext (deploy_base, config_dir, source_dir); record — the run's record, its options'
             "carry_over": {"bundle": path}; save — write_run for this install; key — {"passphrase",
             "private_key"} handed over, or None (a resumed run: the key went with the first run's hand-off);
             carry — carry_over (tests give their own).
    Returns: None. record["carried"] = {"state": "done", "parts": [part], "left": {part: number left}}, or
             {"state": "failed" | "waiting", "error": why, "finish": the command}, saved.
    Fails:   OSError from the run's files or the bundle.
    Feeds:   detach/run_worker, detach/hand_over (a host without systemd)."""
    bundle = record["options"]["carry_over"]["bundle"]
    finish = f"sudo fabricctl carry-over run {bundle}"
    if not key:
        why = "the bundle's key was held only for the first run, and this one was resumed"
        print(f"warning: the carry-over's remaining parts were not run: {why}. Run: {finish}", flush=True)
        record["carried"] = {"state": "waiting", "error": why, "finish": finish}
        save(record)
        return
    print(f"carrying over the rest from {bundle}", flush=True)
    try:
        out = carry(ctx.deploy_base, ctx.config_dir, bundle, key, read_build(ctx.source_dir)["version"], "setup")
        record["carried"] = {"state": "done", "parts": out["parts"], "left": out["left"]}
    except ValidationError as exc:
        print(f"error: the carry-over stopped: {exc}. fabric itself is set up; the parts already carried stay. "
              f"Finish it with: {finish}", flush=True)
        record["carried"] = {"state": "failed", "error": str(exc), "finish": finish}
    save(record)
