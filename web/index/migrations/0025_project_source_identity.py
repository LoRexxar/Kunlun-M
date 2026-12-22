from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('index', '0024_task_result_stage'),
    ]

    operations = [
        migrations.AddField(
            model_name='project',
            name='identity_status',
            field=models.CharField(db_index=True, default='needs_review', max_length=20),
        ),
        migrations.AddField(
            model_name='project',
            name='project_identity',
            field=models.CharField(blank=True, default=None, max_length=500, null=True),
        ),
    ]
