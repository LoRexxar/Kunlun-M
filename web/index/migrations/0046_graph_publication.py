"""旧任务和输入清单保留空引用，不回填。"""
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('index', '0045_task_input_manifest'),
    ]

    operations = [
        migrations.AddField(
            model_name='scantask',
            name='current_publication_id',
            field=models.CharField(max_length=32, null=True),
        ),
        migrations.AddField(
            model_name='taskinputmanifest',
            name='graph_plan',
            field=models.TextField(null=True),
        ),
        migrations.CreateModel(
            name='TaskPublication',
            fields=[
                ('publication_id', models.CharField(max_length=32, primary_key=True, serialize=False)),
                ('task_id', models.IntegerField(db_index=True)),
                ('execution_attempt', models.CharField(max_length=64)),
                ('manifest_id', models.CharField(max_length=64)),
                ('plan_digest', models.CharField(max_length=64)),
                ('directory', models.TextField()),
                ('index_digest', models.CharField(max_length=64)),
                ('evidence', models.TextField()),
                ('evidence_digest', models.CharField(max_length=64)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
            ],
            options={
                'unique_together': {('task_id', 'execution_attempt')},
            },
        ),
    ]
