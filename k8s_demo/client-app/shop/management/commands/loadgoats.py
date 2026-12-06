"""Copies the shared goat data into the shop's database. Does nothing once loaded.

    python3 manage.py loadgoats

Reads /data/goats.sqlite3, or unpacks /data/goats.sqlite3.xz into /tmp first.
Refuses data built for a different schema than the app's migrations.
"""
import lzma
import os
import shutil

from django.contrib.auth.models import User
from django.core.management.base import BaseCommand, CommandError
from django.db import connections, transaction
from django.db.migrations.loader import MigrationLoader

from shop.models import Breed, Goat, Location, Offer, Profile, Review, Transfer

BATCH = 5000
ORDER = [Breed, Location, User, Profile, Goat, Review, Transfer, Offer]


class Command(BaseCommand):
    help = "Load the shared goat data into the database, the first time only."

    def handle(self, *args, **opts):
        if User.objects.exists():
            self.stdout.write("already loaded")
            return
        seed = connections["seed"].settings_dict["NAME"]
        if not os.path.exists(seed):
            packed = seed + ".xz"
            if not os.path.exists(packed):
                raise CommandError("no data: %s or %s" % (seed, packed))
            seed = "/tmp/goats.sqlite3"
            with lzma.open(packed, "rb") as src, open(seed, "wb") as dst:
                shutil.copyfileobj(src, dst)
            connections["seed"].settings_dict["NAME"] = seed

        # The seed file records the migrations it was built with.
        app = sorted(n for (a, n) in MigrationLoader(None, ignore_no_migrations=True).disk_migrations if a == "shop")
        with connections["seed"].cursor() as cur:
            cur.execute("SELECT name FROM django_migrations WHERE app = 'shop' ORDER BY name")
            built = [r[0] for r in cur.fetchall()]
        if built != app:
            raise CommandError("the data was built for schema %s, the app is at %s: rebuild it with makedata"
                               % (built, app))

        with transaction.atomic():
            for model in ORDER:
                rows = []
                n = 0
                for obj in model.objects.using("seed").order_by("pk").iterator(chunk_size=BATCH):
                    obj._state.db = "default"
                    rows.append(obj)
                    if len(rows) == BATCH:
                        model.objects.bulk_create(rows)
                        n += len(rows)
                        rows = []
                model.objects.bulk_create(rows)
                n += len(rows)
                self.stdout.write("%s: %d" % (model._meta.label, n))
        self.stdout.write("done")
