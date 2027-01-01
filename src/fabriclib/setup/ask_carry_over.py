import os

from fabriclib.backup.list_bundles import list_bundles
from fabriclib.backup.make_bundle import FOLDER
from fabriclib.carryover.carry_over import carry_over
from fabriclib.carryover.parts import WORK_DIR
from fabriclib.common.ask import ask, ask_secret
from fabriclib.common.errors import ValidationError
from fabriclib.setup.errors import SetupError
from fabriclib.setup.site.close_upload_dir import close_upload_dir
from fabriclib.setup.site.open_upload_dir import open_upload_dir
from fabriclib.setup.site.pick_bundle import pick_bundle


def wants_carry_over(ctx):
    """Purpose: a terminal's own offer of the carry-over (manual 1.3.7.16.4), after the mode; the setup site offers
             it as its first choice instead (site/ask_start).
    Inputs:  ctx — SetupContext: vars_file, non_interactive, assume_yes, user_vars_file, join_invitation.
    Returns: True when the person answers yes. False, and nothing asked, on an install that has its settings, an
             unattended run, --yes, --file or --join: there the parts are named with `fabricctl carry-over run`.
    Fails:   never for a bad answer: anything but y or yes is no.
    Feeds:   setup/run_setup."""
    if os.path.exists(ctx.vars_file) or ctx.non_interactive or ctx.assume_yes or ctx.user_vars_file \
            or ctx.join_invitation:
        return False
    return ask("setup.carry_over", "Carry over from an install that exists (its CA, DNS, people and sign-in, into a "
               "new domain)? [y/N]: ", "n").strip().lower() in ("y", "yes")


def ask_carry_over(ctx, package_version, folder=FOLDER, bundles=list_bundles, carry=carry_over, upload_dir=None,
                   work_dir=WORK_DIR):
    """Purpose: setup's carry-over (manual 1.3.7.16.4 as built): the old install's bundle and its key, the plan of
             every part shown, one yes, then the parts that run before setup (settings, pki) at once. Setup's own
             questions follow with the carried settings as its answers, and the worker runs the rest when setup
             has finished (detach/run_carry_over). The key stays in memory (ctx.carry_key).
    Inputs:  ctx — SetupContext (deploy_base, config_dir, vars_file, user_vars_file, join_invitation);
             package_version — this package's fabric version; folder — the backups folder; bundles, carry —
             list_bundles and carry_over (tests give their own); upload_dir — on the site, the upload folder, made
             for the bundle's question and removed after it; work_dir — where the settings file is written.
    Returns: {"bundle": path} for the run's record; ctx.carry_key set to {"passphrase", "private_key"},
             ctx.user_vars_file to the settings file the settings part wrote (None when the file holds none), and
             ctx.carried_domain to the old install's domain, which setup offers as the domain's default.
    Fails:   SetupError, nothing changed: fabric is set up here (the command carries over into it), --file or
             --join was given, or the answer at the plan was not yes. A file that is not a source or a wrong key
             is said, and the bundle and the key are asked again. ValidationError from a part that refuses once
             the run has begun (the parts before it stay done; run again they change nothing); OSError.
    Feeds:   setup/run_setup."""
    if os.path.exists(ctx.vars_file):
        raise SetupError("fabric is set up here: carry an old install over into it with sudo fabricctl carry-over "
                         "run <bundle> (manual 4.3.7.9)")
    if ctx.user_vars_file or ctx.join_invitation:
        raise SetupError("a carry-over brings the old install's settings: run setup without --file and --join, or "
                         "name the parts with sudo fabricctl carry-over run <bundle> (manual 3.2.4.2)")
    while True:
        try:
            if upload_dir:
                open_upload_dir(upload_dir)
            path, _ = pick_bundle(lambda prompt, default: ask("carry_over.bundle", prompt, default), folder,
                                  bundles(folder), upload_dir, doing="carried over")
        finally:
            if upload_dir:
                close_upload_dir(upload_dir)
        line = ask_secret("carry_over.key", "The bundle's passphrase, or for a scheduled bundle the private key line "
                                            "(AGE-SECRET-KEY-1…): ").strip()
        key = ({"passphrase": None, "private_key": line} if line.startswith("AGE-SECRET-KEY-1")
               else {"passphrase": line, "private_key": None})
        print("\n  What is carried over, part by part:")
        try:
            carry(ctx.deploy_base, ctx.config_dir, path, key, package_version, "setup", running=False,
                  work_dir=work_dir)
            break
        except ValidationError as exc:
            print(f"\n  Refused, nothing changed: {exc}. Give the bundle and its key again.")
    if ask("carry_over.start", "Carry these over: the settings and the CA now, the rest when setup has finished? "
           "[y/N]: ", "n").strip().lower() not in ("y", "yes"):
        raise SetupError("stopped at the carry-over's plan: nothing was carried or changed")
    out = carry(ctx.deploy_base, ctx.config_dir, path, key, package_version, "setup", work_dir=work_dir)
    ctx.user_vars_file = out["settings_file"]
    ctx.carried_domain = out.get("domain")
    ctx.carry_key = key
    return {"bundle": path}
