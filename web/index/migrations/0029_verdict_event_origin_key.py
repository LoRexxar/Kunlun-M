import hashlib

from django.db import migrations, models


def backfill_origin(apps, schema_editor):
    VerdictEvent = apps.get_model('index', 'VerdictEvent')
    for event in VerdictEvent.objects.filter(origin_key='').iterator():
        raw = '{}:{}:{}:{}:{}:{}:{}'.format(
            event.pk, event.vul_id, event.created_at, event.old_status,
            event.new_status, event.source, event.actor)
        event.origin_key = hashlib.sha256(raw.encode('utf-8')).hexdigest()[:64]
        event.save(update_fields=['origin_key'])


class Migration(migrations.Migration):

    dependencies = [
        ('index', '0028_dispatch_claim_and_triage_jobs'),
    ]

    operations = [
        migrations.AddField(
            model_name='verdictevent',
            name='origin_key',
            field=models.CharField(blank=True, db_index=True, default='', max_length=64),
        ),
        migrations.RunPython(backfill_origin, migrations.RunPython.noop),
    ]
