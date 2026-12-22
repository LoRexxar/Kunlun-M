from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('index', '0030_execution_attempts'),
    ]

    operations = [
        migrations.AddField(
            model_name='aitriagequeue',
            name='owner_token',
            field=models.CharField(blank=True, default='', max_length=64),
        ),
        migrations.AddField(
            model_name='aitriagequeue',
            name='lease_expires_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='aitriagequeue',
            name='next_retry_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='aitriagequeue',
            name='last_attempt_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
    ]
