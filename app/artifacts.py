"""Artifact construction: dispatch to a profile or the generic grant."""
import json

from . import profiles
from .profiles import generic


def build(service, row, grantor_email: str) -> dict:
    subject = json.loads(row["subject"])
    profile = profiles.get(subject.get("app"))
    if profile is not None:
        return profile.artifact(service, row, grantor_email, subject)
    return generic.artifact(service, row, grantor_email, subject)
