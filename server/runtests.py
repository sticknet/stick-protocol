#!/usr/bin/env python
"""Runs the library's tests against SQLite with the stub apps in tests/: `python runtests.py [test labels]`."""
import os
import sys

import django
from django.conf import settings
from django.test.utils import get_runner

if __name__ == '__main__':
    os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'tests.settings')
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    django.setup()
    labels = sys.argv[1:] or ['tests']
    failures = get_runner(settings)(verbosity=1).run_tests(labels)
    sys.exit(bool(failures))
