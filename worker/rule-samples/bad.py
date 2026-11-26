# Intentionally insecure samples used by CI to prove every rule fires.
import pickle
import subprocess

import yaml

password = "changeme-example"
eval(input())
subprocess.run("ls", shell=True)
yaml.load(open("x"))
pickle.loads(b"")
