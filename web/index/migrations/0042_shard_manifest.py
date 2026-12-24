from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [('index', '0041_write_batches')]
    operations = [
        migrations.AddField(
            model_name='taskwritebatch', name='shard_manifest', field=models.TextField(null=True),
        ),
    ]
