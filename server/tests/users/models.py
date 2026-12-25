"""The fields of the integrator's user and device models that the library reads or writes."""
import uuid

from django.contrib.auth.models import AbstractUser
from django.db import models


class User(AbstractUser):
    id = models.CharField(primary_key=True, max_length=36, default=uuid.uuid4)
    password_salt = models.CharField(max_length=44, blank=True, null=True)
    one_time_id = models.CharField(max_length=100, blank=True, null=True)
    local_id = models.IntegerField(blank=True, null=True)
    next_pre_key_id = models.IntegerField(blank=True, null=True)
    finished_registration = models.BooleanField(default=False)
    blocked = models.ManyToManyField('self', symmetrical=False, blank=True, related_name='blocked_by')
    connections = models.ManyToManyField('self', blank=True)
    groups = models.ManyToManyField('groups.Group', blank=True)  # replaces the auth groups, as the integrator does

    def get_connections_ids(self):
        return list(self.connections.values_list('id', flat=True))


class Device(models.Model):
    device_id = models.CharField(max_length=1000)
    name = models.CharField(max_length=100)
    user = models.ForeignKey(User, on_delete=models.CASCADE, blank=True, null=True, related_name='devices')
    chat_id = models.CharField(max_length=1000, blank=True, null=True)
