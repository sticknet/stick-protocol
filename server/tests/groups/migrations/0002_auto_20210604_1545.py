# The library's own migrations depend on a migration of this name in the integrator's `groups` app.
from django.db import migrations


class Migration(migrations.Migration):

    dependencies = [
        ('groups', '0002_initial'),
    ]

    operations = []
