from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('index', '0032_verdict_lookup_indexes'),
    ]

    operations = [
        migrations.AddField(
            model_name='scantask',
            name='settled_execution_attempt',
            field=models.CharField(blank=True, default='', max_length=64),
        ),
    ]
