from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('stick_protocol', '0013_auto_20220917_1815'),
    ]

    operations = [
        migrations.AddField(
            model_name='prekey',
            name='used_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
    ]
