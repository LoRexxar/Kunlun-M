from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('index', '0027_ai_triage_provenance'),
    ]

    operations = [
        migrations.AddField(
            model_name='scantask',
            name='claim_expires_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='scantask',
            name='dispatch_attempt',
            field=models.CharField(blank=True, default='', max_length=64),
        ),
        migrations.AddField(
            model_name='aitriagequeue',
            name='attempts',
            field=models.IntegerField(default=0),
        ),
        migrations.AddField(
            model_name='aitriagequeue',
            name='evidence_version',
            field=models.CharField(blank=True, default='', max_length=64),
        ),
        migrations.AddField(
            model_name='aitriagequeue',
            name='job_key',
            field=models.CharField(blank=True, db_index=True, default='', max_length=64),
        ),
        migrations.AddField(
            model_name='aitriagequeue',
            name='task_id',
            field=models.IntegerField(blank=True, db_index=True, null=True),
        ),
    ]
