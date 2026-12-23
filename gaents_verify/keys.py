"""The public keys gaents signs records with (Ed25519, base64url, raw 32 bytes, no padding).

A record signed by any key listed here is ours. When a key is added, a new release of this package lists it; a key is
never removed from this list, so records signed earlier keep verifying.
"""

PUBLISHED_KEYS = (
    "yC0f47htAX_aU4KQZ0hZoyRRUNdFm1KD89KjdnSYb5U",
)
