from django.apps import AppConfig


class CveFeedConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "cveFeed"
    verbose_name = "CVE Feed (cve.now)"

    def ready(self):
        """Register the system checks and the internal view hooks. (The check that kept the generated-templates directory apart from nuclei's template
        root is gone with the root: the server keeps no copy of the community templates.)"""
        from cveFeed import checks  # noqa: F401 - registers the system checks
        from cveFeed import exclusions
        exclusions.connect()  # a write of an exclusion list resets its cached copies
        from cveFeed import internal_view
        internal_view.connect()
        from django.db.models.signals import post_migrate
        post_migrate.connect(settle_ports, sender=self, dispatch_uid='cvengine-settle-ports')


def settle_ports(sender, using='default', plan=(), **kwargs):
    """The last step of every ``migrate``: the stored ports get the state the shared rule gives them (cveFeed.port_trim.settle), so that every reader, the
    SQL ones too, counts the same services from the first page an updated server shows. Idempotent, and it reads only addresses with many silent ports.
    Never raises: the update step ``settle_unproven_ports`` does the same again when a worker starts."""
    import logging

    if using != 'default' or any(backwards for _migration, backwards in plan):  # rolling back: the older code does not know the state
        return
    from cveFeed import port_trim
    try:
        port_trim.settle()
    except Exception:  # noqa: BLE001 - a migration must not fail on this
        logging.getLogger(__name__).warning('could not settle the ports after the migration; the update step does it', exc_info=True)
