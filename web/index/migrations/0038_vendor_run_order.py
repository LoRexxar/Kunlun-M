from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('index', '0037_import_task_identity_map'),
    ]

    operations = [
        migrations.AddField(
            model_name='projectvendors',
            name='published_run_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='scantask',
            name='ordering_time_valid',
            field=models.BooleanField(default=True),
        ),
    ]
