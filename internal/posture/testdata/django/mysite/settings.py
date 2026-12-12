import os

SECRET_KEY = 'dummy-CANARY-django-secret'
DEBUG = True
ALLOWED_HOSTS = ['*']
DATABASES = {'default': {'PASSWORD': os.environ.get('DB_PASSWORD')}}
