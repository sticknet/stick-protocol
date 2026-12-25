#   Copyright © 2018-2026 Sticknet.
#
#   This source code is licensed under the GPLv3 license found in the
#   LICENSE file in the root directory of this source tree.

from django.core.management.base import BaseCommand

from stick_protocol.stick_protocol import StickProtocol


class Command(BaseCommand):
    help = ('Counts the stored private-key ciphers in each backup format (v1: AES-CBC per key, v2: AES-GCM under '
            'one account key) and the accounts that still hold a v1 row. Reads only.')

    def handle(self, *args, **options):
        report = StickProtocol.key_cipher_report()
        self.stdout.write('%-16s %8s %8s %8s' % ('key type', 'v1', 'v2', 'other'))
        for name, _ in StickProtocol.KEY_GROUPS:
            counts = report[name]
            self.stdout.write('%-16s %8d %8d %8d' % (name, counts[1], counts[2], counts[None]))
        self.stdout.write('accounts with a v1 row: %d' % report['accounts_with_v1'])
