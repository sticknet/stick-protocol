"""
Settings for the library's own test run (`python runtests.py` from `server/`): SQLite in memory, and two stub apps
standing in for the integrator's user and group models. The library's migrations depend on an app labelled `groups`
(`groups.0002_auto_20210604_1545`) and on the swappable user model, so the stubs carry migrations of those names.
"""
SECRET_KEY = 'stick-protocol-tests'
USE_TZ = True
DEFAULT_AUTO_FIELD = 'django.db.models.AutoField'
INSTALLED_APPS = [
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'tests.users',
    'tests.groups',
    'stick_protocol',
]
DATABASES = {'default': {'ENGINE': 'django.db.backends.sqlite3', 'NAME': ':memory:'}}
AUTH_USER_MODEL = 'users.User'
GROUP_MODEL = 'groups.Group'
PASSWORD_HASHERS = ['django.contrib.auth.hashers.MD5PasswordHasher']  # fast; the hash is not under test
