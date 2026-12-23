from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('index', '0036_vendor_execution_order'),
    ]

    operations = [
        migrations.AddField(
            model_name='scantask',
            name='source_run_id',
            field=models.CharField(blank=True, db_index=True, default='', max_length=80),
        ),
        migrations.CreateModel(
            name='ImportTaskMap',
            fields=[
                ('id', models.AutoField(auto_created=True, primary_key=True,
                                        serialize=False, verbose_name='ID')),
                ('project_id', models.IntegerField(db_index=True)),
                ('source_run_key', models.CharField(max_length=80)),
                ('task_id', models.IntegerField(db_index=True)),
                ('old_project_id', models.IntegerField(blank=True, null=True)),
                ('old_task_id', models.IntegerField(blank=True, null=True)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
            ],
            options={
                'unique_together': {('project_id', 'source_run_key')},
            },
        ),
    ]
