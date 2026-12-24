"""Comparison input. Each function illustrates one change for the reviewed checks."""
import hashlib
from pathlib import Path
from uuid import uuid4
from django.core.validators import FileExtensionValidator
from flask import Flask, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.security import generate_password_hash

app = Flask(__name__)
limiter = Limiter(get_remote_address, app=app)


@app.post('/login')
@limiter.limit('5 per minute')
def login():
    return '', 204


def password_digest(password):
    return generate_password_hash(password, method='scrypt')


def file_checksum(data):
    return hashlib.sha256(data).hexdigest()


def store_validated_upload(private_directory):
    document = request.files['document']
    document.save(Path(private_directory) / uuid4().hex)


extension_policy = FileExtensionValidator(allowed_extensions=['pdf'])
