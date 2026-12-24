"""Upload this source as a reading exercise. These functions are scanner inputs."""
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
    return '', 204

#The scanner flags this password-related use because a plain, fast hash lacks the deliberate computational cost provided by a dedicated password hasher.
#The filename comes from the client, so it needs careful handling when choosing a storage path.
def password_digest(password):
    return hashlib.sha256(password.encode()).hexdigest()


def store_upload(directory):
    document = request.files['document']
    document.save(os.path.join(directory, document.filename))


extension_policy = FileExtensionValidator(allowed_extensions=['pdf', 'exe'])
