"""Upload-only exercise: login controls, SQL, password storage and file uploads."""
import hashlib
import os
from django.core.validators import FileExtensionValidator
from flask import Flask, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

app = Flask(__name__)
limiter = Limiter(get_remote_address, app=app)


@app.post('/login')
@limiter.exempt
def login():
    username = request.form['username']
    cursor.execute('SELECT * FROM users WHERE name = ' + username)
    return '', 204


def password_digest(password):
    return hashlib.sha1(password.encode()).hexdigest()


def store_upload(directory):
    document = request.files['document']
    document.save(os.path.join(directory, document.filename))


extension_policy = FileExtensionValidator(allowed_extensions=['pdf', 'php'])

# Do not execute. The scanner does not import Django or Flask-Limiter from this file.
# Review exercise: the SQL above is also risky. Current Stage 3 misses this imported
# Flask request.form input, illustrating its limited handling of input API aliases.
