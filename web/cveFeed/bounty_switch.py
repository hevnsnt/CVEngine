"""The instance switch for the bug bounty feature: ``CVENGINE_BOUNTY``.

On (the default) the feature works as docs/BUG-BOUNTY.md describes. ``0``, ``false``, ``no`` or ``off`` turns it off for everyone,
App Admins included: the Bug bounty page and its rail entry are gone, every /cve/bounty and /cve/api/bounty request answers 404, no
user can be authorized for it, no engagement (and so no bug bounty project) can be created, the account, admin and agent API
``bugbounty_enabled`` fields read false, and the program catalogue is never fetched.

The switch only hides and refuses. Rows an instance already holds are kept, and the scan gates of an existing engagement's project
(scope, automated testing, no secret validation) keep applying, so turning the feature off never widens what a scan may touch.

Read on every call, with no import of Django or other cveFeed modules, so the tenancy middleware can ask it cheaply.
"""
import os

OFF_VALUES = ('0', 'false', 'no', 'off')
REASON = 'bug bounty is turned off on this instance'


def enabled():
    """False when ``CVENGINE_BOUNTY`` is ``0``, ``false``, ``no`` or ``off`` (any case); on otherwise, including unset or empty."""
    return os.environ.get('CVENGINE_BOUNTY', '1').strip().lower() not in OFF_VALUES
