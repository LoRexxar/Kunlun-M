from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('index', '0038_vendor_run_order'),
    ]

    operations = [
        migrations.AddField(
            model_name='scantask',
            name='export_target_key',
            field=models.CharField(blank=True, db_index=True, default='', max_length=1000),
        ),
        migrations.AddField(
            model_name='scantask',
            name='vendor_snapshot_valid',
            field=models.BooleanField(blank=True, default=None, null=True),
        ),
        migrations.AddField(
            model_name='scantask',
            name='snapshot_history',
            field=models.TextField(blank=True, default=''),
        ),
        migrations.CreateModel(
            name='TaskVendorSnapshot',
            fields=[
                ('id', models.AutoField(primary_key=True, serialize=False)),
                ('project_id', models.IntegerField(db_index=True)),
                ('task_id', models.IntegerField(db_index=True)),
                ('name', models.CharField(max_length=200)),
                ('version', models.CharField(max_length=50, null=True)),
                ('language', models.CharField(max_length=20)),
                ('source', models.CharField(default=None, max_length=100, null=True)),
                ('ext', models.CharField(default=None, max_length=100, null=True)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
            ],
            options={
                'unique_together': {('task_id', 'name', 'language', 'source')},
            },
        ),
    ]
