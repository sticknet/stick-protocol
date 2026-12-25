from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('stick_protocol', '0014_prekey_used_at'),
    ]

    operations = [
        migrations.AddField(
            model_name='identitykey',
            name='prev_key_id',
            field=models.IntegerField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='identitykey',
            name='signature',
            field=models.CharField(blank=True, max_length=88, null=True),
        ),
    ]
