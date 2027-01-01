from fabriclib.common.errors import ValidationError


class NotAllPublished(ValidationError):
    """Same-domain mode's publish step wrote every record it could and left some out: each is a name a joined
    machine or AD already holds (manual 1.4.1.15.2). A caller that must go on (setup, a full apply) reports it and
    continues; one that answers a person (DNS' own Apply, Sync now) fails with it."""
