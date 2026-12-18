# samples/make_malicious.py
"""
Creates samples/malicious.pkl — a pickle whose __reduce__ calls os.system
with a harmless marker command. DO NOT call pickle.load() on it.
"""
import os
import pickle

OUT = os.path.join(os.path.dirname(__file__), "malicious.pkl")


class Evil:
    def __reduce__(self):
        return (os.system, ("echo scanner_test > /tmp/scanner_test",))


with open(OUT, "wb") as f:
   pickle.dump(Evil(), f, protocol=2)

print(f"Wrote {OUT} ({os.path.getsize(OUT)} bytes). Do not unpickle.")