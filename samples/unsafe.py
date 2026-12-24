import pickle
import requests
import subprocess

username = input('Name: ')
cursor.execute('SELECT * FROM users WHERE name = ' + username)
password = 'classroom_example_only'
open(username)
eval(username)
requests.get('https://example.test', verify=False)
pickle.loads(b'example')
subprocess.run('echo hello', shell=True)

# Upload this file; do not execute it. The missing cursor is deliberate: parsers
# can inspect structure without a working database or imported runtime packages.
# Expected Stage 3: SQL, credential, path and eval candidates.
# Expected Stage 4: TLS, pickle, shell and eval indicators.
# Some findings overlap. This file is a teaching example, not a training dataset.
