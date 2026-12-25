"""The group model the library's Party refers to, with the member helpers `get_stick_id` calls."""
import uuid

from django.conf import settings
from django.db import models


class Group(models.Model):
    id = models.CharField(primary_key=True, max_length=36, default=uuid.uuid4)
    members = models.ManyToManyField(settings.AUTH_USER_MODEL, blank=True, related_name='member_of')

    def get_members_ids(self):
        return list(self.members.filter(is_active=True, finished_registration=True).values_list('id', flat=True))

    def get_members_otids(self):
        return list(self.members.filter(is_active=True, finished_registration=True).values_list('one_time_id', flat=True))
