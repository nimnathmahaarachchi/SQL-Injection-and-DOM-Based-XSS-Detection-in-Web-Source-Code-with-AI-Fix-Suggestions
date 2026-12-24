"""Upload-only exercise: several kinds of external input reach sensitive APIs."""
import os
import pickle
import requests
import subprocess

value = input('Search, file or command: ')
cursor.execute('SELECT * FROM users WHERE name = ' + value)
open(value)
eval(value)
os.system(value)
password = 'demo_only_not_a_real_password'
requests.get('https://example.test', verify=False)
pickle.loads(b'demo_only_not_a_pickle')
subprocess.run(value, shell=True)

# The scanner reads this file as text. Do not execute this example.
# Placeholder cursor and data are deliberate; no database or network is needed.
