from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("index", "0040_vendor_snapshot_expected")]
    operations = [
        migrations.CreateModel(
            name="TaskWriteBatch",
            fields=[
                ("id", models.AutoField(primary_key=True)),
                ("task_id", models.IntegerField()),
                ("execution_attempt", models.CharField(max_length=64, default="")),
                ("producer", models.CharField(max_length=64)),
                ("batch_key", models.CharField(max_length=160)),
                ("state", models.CharField(max_length=16, default="OPEN")),
                ("owner", models.CharField(max_length=32)),
                ("expected_rows", models.IntegerField()),
                ("payload_digest", models.CharField(max_length=64, default="")),
            ],
            options={"unique_together": {("task_id", "execution_attempt", "producer", "batch_key")}},
        ),
        migrations.AddField(
            "taskresultstage",
            "batch",
            models.ForeignKey("index.TaskWriteBatch", null=True, on_delete=models.PROTECT),
        ),
        migrations.AddField("taskresultstage", "ordinal", models.IntegerField(null=True)),
        migrations.AlterUniqueTogether("taskresultstage", {("batch", "ordinal")}),
    ]
