#   Copyright © 2018-2026 Sticknet.
#
#   This source code is licensed under the GPLv3 license found in the
#   LICENSE file in the root directory of this source tree.

import argparse

from django.core.management.base import BaseCommand

from stick_protocol.stick_protocol import StickProtocol


def non_negative_int(value):
    days = int(value)
    if days < 0:
        raise argparse.ArgumentTypeError('--days must not be negative')
    return days


class Command(BaseCommand):
    help = ("Deletes used PreKeys that no sender key references and that were used more than --days ago. "
            "Reports only, unless --apply is given.")

    def add_arguments(self, parser):
        parser.add_argument('--days', type=non_negative_int, default=7, help='grace period in days (default 7)')
        parser.add_argument('--apply', action='store_true', help='delete; without it the command only reports')

    def handle(self, *args, **options):
        result = StickProtocol.prune_pre_keys(older_than_days=options['days'], apply=options['apply'])
        mode = 'applied' if options['apply'] else 'dry run'
        self.stdout.write('prune_pre_keys %s: %d unstamped used PreKeys%s, %d prunable, %d deleted' % (
            mode, result['stamped'], ' stamped' if options['apply'] else '', result['candidates'], result['deleted']))
