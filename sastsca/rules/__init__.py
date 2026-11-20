from . import hardcoded_secret, unsafe_calls, sql_injection, unsafe_deserialization, weak_crypto

RULES = (hardcoded_secret, unsafe_calls, sql_injection, unsafe_deserialization, weak_crypto)
