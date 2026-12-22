from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('index', '0031_triage_queue_leases'),
    ]

    operations = [
        migrations.AddIndex(
            model_name='verdictevent',
            index=models.Index(fields=['cvi_id', 'pattern_hash'],
                               name='verdict_rule_pattern_idx'),
        ),
        migrations.AddIndex(
            model_name='verdictevent',
            index=models.Index(fields=['pattern_hash'],
                               name='verdict_pattern_idx'),
        ),
    ]
