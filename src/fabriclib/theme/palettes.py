"""The palettes fabric ships (manual 1.8.6.NEW-modern-look): each {mode: the 30 colours in constants.KEYS' order}. Every
pair of constants.PAIRS passes in both modes (tests/theme/theme_test.py)."""
from fabriclib.theme.constants import KEYS

DEFAULT = "Sandstone"


def _colours(text):
    """Purpose: a palette's colours by name.
    Inputs:  text — 30 colours without their `#`, in KEYS' order.
    Returns: {name: "#rrggbb"}.
    Fails:   ValueError when there are not 30.
    Feeds:   PALETTES."""
    return {k: "#" + v for k, v in zip(KEYS, text.split(), strict=True)}


PALETTES = {name: {"light": _colours(light), "dark": _colours(dark)} for name, light, dark in (
    ("Sandstone",
     "f6f4f0 fffdfa efebe4 e0d9ce 8a7f70 efebe4 4a4237 fffdfa 0b625c 221d17 5f5649 0b625c 0b625c 8a3fa8 935000 "
     "dff0ec 0b625c 0b625c 084a45 ffffff 2c7a2f e7f3e3 935000 fbefd9 b3261e fbe8e5 2a9083 c4471f 0b625c 2a9f90",
     "14120f 1c1a16 25221d 353029 706658 1c1a16 b1a696 12312d 8af2e0 efe9e0 b1a696 3fc2b2 3fc2b2 cf96e6 e9a84d "
     "12312d 8af2e0 3fc2b2 8af2e0 04201d 78c66f 172814 e9a84d 2f2312 f38a78 371a14 3fc2b2 f38a78 16a394 8af2e0"),
    ("Harbor",
     "f3f6f9 ffffff eaeff4 d5dde6 74828f 10243a bccbdd 1d3d60 ffffff 14202c 4f5f6e 1f5fae 1f5fae 7a45b8 9a5000 "
     "e2ecf9 1f5fae 1f5fae 174a8a ffffff 1b7a3a e5f4ea 8f5200 fdf1dc b42323 fbe9e9 4a82c8 c2410c 1f5fae 6792c8",
     "0c1218 131b23 1a242e 27343f 5f6f7e 0f161d 9bacbc 152c48 a9ccfb e3eaf1 9bacbc 7db2f5 7db2f5 c39af0 e2a54a "
     "152c48 a9ccfb 7db2f5 a9ccfb 08203d 56c27a 10281a e2a54a 2c2111 f2807a 341818 7db2f5 f2807a 5f87ba c4dcfa"),
    ("Graphite",
     "f4f4f6 ffffff ededf1 dcdce2 7d7d8a 18181d b9b9c4 2f2f3a ffffff 18181d 56565f 4b44d4 4b44d4 a8327f 9a4d00 "
     "ebeafc 4b44d4 4b44d4 3a33b8 ffffff 1f7a3c e6f4ea 9a4d00 fdf0e0 c01933 fce9ec 6b66e0 d0364e 4b44d4 8884e3",
     "101012 18181c 212127 2d2d35 65656f 131316 a3a3ae 25244d c3c7ff ececf1 a3a3ae a3a9ff a3a9ff e48ccb f0ae4c "
     "25244d c3c7ff a3a9ff c3c7ff 16134a 5ccf86 11291a f0ae4c 2e2211 ff8593 36161c 8f95f5 ff8593 7c80c2 d6d8ff"),
    ("Ember",
     "f8f5f4 ffffff f1ebe8 e4dbd7 8c7b74 2b1f1b d6c6bf 50301f ffe0cf 241a17 65544d b03a08 b03a08 0f6b75 6b4fa3 "
     "fce7dd b03a08 b03a08 8c2d05 ffffff 1f7a45 e4f4ea 865600 fbf0d6 b0123b fbe6ec d8692f 1d7f8c b03a08 cb7d5c",
     "151110 1e1816 2a211e 3b302c 7d6b64 1a1413 bba9a2 45240f ffc4a3 f3eae6 bba9a2 ff9d6b ff9d6b 5cc8d3 bda4f2 "
     "45240f ffc4a3 ff9d6b ffb994 361303 62c98a 12291b e8bd4f 2d2510 ff8aa5 3b1520 ff9d6b 5cc8d3 c27751 ffd3bc"),
    ("Orchid",
     "f8f4f8 ffffff f1eaf1 e3d8e3 897888 34173a d9c5dc 57295f ffffff 22182a 62545f 8a2a86 8a2a86 1c62a8 9a5200 "
     "f8e6f7 8a2a86 8a2a86 6c1e69 ffffff 24783f e6f4ea 8f5400 fcf0dc b3202c fbe8ea b35daf 2f78bd 8a2a86 b67bb4",
     "141015 1d181f 28212b 3a303d 786a7b 18131a b9a8bc 432345 f5c3f2 f1e9f2 b9a8bc e99be5 e99be5 86b8f2 ecac58 "
     "432345 f5c3f2 e99be5 f5c3f2 3a0d38 6fca87 13291a ecac58 2f2312 ff8c8c 3a181a d987d5 86b8f2 b176ae f5d2f3"),
    ("High contrast",
     "ffffff ffffff f0f0f0 767676 404040 000000 ffffff ffffff 000000 000000 333333 0000b8 0000b8 6a007a 6b3a00 "
     "e6e6ff 0000b8 000000 333333 ffffff 005a1a e6f5e9 6b3a00 fff3d9 9e0000 ffeaea 0000b8 c24100 0000b8 8080dc",
     "000000 0a0a0a 1f1f1f 8c8c8c c0c0c0 000000 ffffff ffe14d 000000 ffffff d6d6d6 8fd3ff ffe14d ffb3f5 ffc27a "
     "333000 ffe14d ffe14d ffffff 000000 7dff9b 002b0c ffd27a 2e2000 ffaaaa 3a0000 8fd3ff ffc27a c2ab3b fff2af"),
)}

# a follower that starts on another main colour than rules.RULES says, per palette
STARTS = {"Ember": {"blocked": "accent2"}, "Orchid": {"blocked": "accent2"}, "High contrast": {"blocked": "accent3"}}
