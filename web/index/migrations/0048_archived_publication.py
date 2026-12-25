import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('index', '0047_publication_delivery'),
    ]

    operations = [
        migrations.CreateModel(
            name='ArchivedPublication',
            fields=[
                ('task', models.OneToOneField(on_delete=django.db.models.deletion.CASCADE, primary_key=True, serialize=False, to='index.scantask')),
                ('project_id', models.IntegerField()),
                ('source_id', models.CharField(db_index=True, max_length=32)),
                ('archive_digest', models.CharField(max_length=64)),
                ('payload', models.TextField()),
                ('checksum', models.CharField(max_length=64)),
            ],
        ),
    ]
