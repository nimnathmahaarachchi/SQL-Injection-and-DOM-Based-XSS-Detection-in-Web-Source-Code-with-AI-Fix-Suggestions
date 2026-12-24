import json
import requests
import subprocess

username = input('Name: ')
cursor.execute('SELECT * FROM users WHERE name = ?', (username,))
data = json.loads('{"name": "student"}')
requests.get('https://example.test', verify=True)
subprocess.run(['echo', 'hello'], shell=False)

# Expected: no matches from the included starter rules.
# SQL text stays fixed and values are bound separately. JSON reads data, not code.
# This result does not prove complete security, and the file is not meant to run.
