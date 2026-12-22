from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('index', '0029_verdict_event_origin_key'),
    ]

    operations = [
        migrations.AddField(
            model_name='scantask',
            name='execution_attempt',
            field=models.CharField(blank=True, db_index=True, default='', max_length=64),
        ),
        migrations.AddField(
            model_name='taskresultstage',
            name='execution_attempt',
            field=models.CharField(blank=True, db_index=True, default='', max_length=64),
        ),
    ]
