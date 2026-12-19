import re

RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "TXT", "SRV"]
# the menu's HOST_RE (validate_record) without the underscore a record name may have: BIND will not load a zone
# named with one (found by tests/zones); lowercase, at least two labels, no leading or trailing hyphen
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
ZONE_RE = re.compile(rf"^{LABEL}(?:\.{LABEL})+\Z")          # \Z: "$" would take a line break after the name
# a zone under these needs no "Hide the public name" (manual 1.4.1.3): the private-use names (RFC 6761, ICANN's
# .internal; home.arpa, RFC 8375, is checked apart) and the common home ones: no public answer is hidden
PRIVATE_TLDS = ("internal", "lan", "local", "test", "localhost", "invalid", "example")
# BIND's container, where fabric reads a zone as BIND serves it (named-compilezone; the kea suite points it at its own)
BIND_CONTAINER = "bind9"
