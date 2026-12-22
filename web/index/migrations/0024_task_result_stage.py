from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('index', '0023_result_analysis'),
    ]

    operations = [
        migrations.CreateModel(
            name='TaskResultStage',
            fields=[
                ('id', models.AutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('task_id', models.IntegerField(db_index=True)),
                ('sequence', models.IntegerField(default=0)),
                ('params_json', models.TextField()),
                ('chain_json', models.TextField(default='[]')),
                ('published', models.BooleanField(db_index=True, default=False)),
                ('published_result_id', models.IntegerField(blank=True, null=True)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
            ],
            options={
                'ordering': ('task_id', 'sequence', 'id'),
                'indexes': [models.Index(fields=['task_id', 'published'], name='task_stage_task_pub_idx')],
            },
        ),
    ]
