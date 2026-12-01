from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):
    """The links between users and their OpenID Connect provider accounts (single sign-on, docs/OIDC.md). A new table: the version before
    never reads it, so a rollback leaves it in place unused."""

    dependencies = [
        ('dashboard', '0040_ai_budget_bulk_model'),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name='OidcIdentity',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('issuer', models.CharField(max_length=300)),
                ('subject', models.CharField(max_length=255)),
                ('email', models.CharField(blank=True, default='', max_length=254)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('last_login_at', models.DateTimeField(blank=True, null=True)),
                ('user', models.ForeignKey(on_delete=models.deletion.CASCADE, related_name='oidc_identities', to=settings.AUTH_USER_MODEL)),
            ],
            options={
                'constraints': [models.UniqueConstraint(fields=('issuer', 'subject'), name='uniq_oidc_issuer_subject')],
            },
        ),
    ]
