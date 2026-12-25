import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('index', '0046_graph_publication'),
    ]

    operations = [
        migrations.CreateModel(
            name='PublicationDelivery',
            fields=[
                ('publication', models.OneToOneField(on_delete=django.db.models.deletion.PROTECT, primary_key=True, serialize=False, to='index.taskpublication')),
                ('target_key', models.CharField(db_index=True, max_length=1000)),
                ('path', models.TextField()),
                ('digest', models.CharField(max_length=64)),
                ('status', models.CharField(max_length=20)),
                ('delivered_at', models.DateTimeField(null=True)),
                ('superseded', models.BooleanField(default=False)),
            ],
        ),
    ]
