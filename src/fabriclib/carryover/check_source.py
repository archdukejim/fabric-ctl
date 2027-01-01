from fabriclib.backup.check_bundle import check_bundle
from fabriclib.backup.fabric_version import fabric_version
from fabriclib.backup.require_all_sections import require_all_sections
from fabriclib.common.errors import ValidationError


def check_source(path, package_version, v=None):
    """Purpose: whether a file is a carry-over's source (manual 1.3.7.16.1, 1.3.7.16.4, 1.3.7.NEW-file), before any key
             is asked: a whole bundle made by this release or later, which says what it can feed, and not one of
             this same domain.
    Inputs:  path — the file; package_version — this package's fabric version; v — this install's vars.yaml once
             it is set up, or None.
    Returns: the bundle's manifest (check_bundle's).
    Fails:   ValidationError: not a bundle, not whole or of some sections only (check_bundle,
             require_all_sections); made before the carry-over existed, with the way out; made by a newer fabric;
             of this install's own domain and AD domain (that is a restore).
    Feeds:   carryover/run_carry_over_command."""
    manifest = check_bundle(path)
    require_all_sections(manifest)
    if "carry_over" not in manifest:
        raise ValidationError(f"{path} was made by fabric {manifest.get('fabric_version') or '?'}, before the "
                              "carry-over (0.12.0): upgrade the old install to this release, make a bundle there "
                              "(`sudo fabricctl backup`), and carry over from that one")
    made, have = fabric_version(manifest.get("fabric_version")), fabric_version(package_version)
    if made and have and made > have:
        raise ValidationError(f"{path} was made by fabric {manifest['fabric_version']}, newer than this package "
                              f"({package_version}): install that version or newer first")
    if v and v.get("ad_domain") and (manifest.get("domain"), manifest.get("ad_domain")) == \
            (v.get("domain"), v.get("ad_domain")):
        raise ValidationError(f"{path} is a bundle of this same domain ({v['ad_domain']}): putting it back is a "
                              "restore (`sudo fabricctl restore`, manual 1.3.7.6), not a carry-over")
    return manifest
