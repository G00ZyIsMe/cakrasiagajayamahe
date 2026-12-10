"""Most tests log in as the seeded Super Admin with only a password. The strict rules
(T5, T7) have their own test, which starts processes without this setting."""
import os

os.environ.setdefault("GARUDA_RELAXED_LOGIN", "1")
