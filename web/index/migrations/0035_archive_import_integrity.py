from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('index', '0034_task_export_vendor_staging'),
    ]

    operations = [
        migrations.AddField(
            model_name='scantask',
            name='archived_state',
            field=models.IntegerField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='scantask',
            name='archived_pid',
            field=models.IntegerField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='scantask',
            name='archived_execution_attempt',
            field=models.CharField(blank=True, default='', max_length=64),
        ),
        migrations.AddField(
            model_name='scantask',
            name='archived_started_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.CreateModel(
            name='ImportBatch',
            fields=[
                ('id', models.AutoField(auto_created=True, primary_key=True,
                                        serialize=False, verbose_name='ID')),
                ('archive_digest', models.CharField(db_index=True, max_length=64)),
                ('old_project_hash', models.CharField(blank=True, default='',
                                                      max_length=64)),
                ('target_project_id', models.IntegerField(db_index=True)),
                ('report_json', models.TextField(default='')),
                ('created_at', models.DateTimeField(auto_now_add=True)),
            ],
            options={
                'unique_together': {('archive_digest', 'target_project_id')},
            },
        ),
    ]
