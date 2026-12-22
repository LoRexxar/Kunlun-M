from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('index', '0025_project_source_identity'),
    ]

    operations = [
        migrations.CreateModel(
            name='ScanSlot',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('slot', models.IntegerField(unique=True)),
                ('task_id', models.IntegerField(blank=True, db_index=True, null=True)),
                ('claim', models.CharField(default='', max_length=64)),
                ('updated_at', models.DateTimeField(auto_now=True)),
            ],
            options={
                'ordering': ('slot',),
            },
        ),
    ]
