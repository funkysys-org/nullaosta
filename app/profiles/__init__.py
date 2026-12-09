"""Application profiles: optional specialisations of the generic grant."""
from . import generic, permesso_scan

_PROFILES = {permesso_scan.APP: permesso_scan}


def get(app_id):
    """Return the profile module for ``app_id``, or None for generic apps."""
    return _PROFILES.get(app_id)
